package agent

import (
	"strings"
	"sync/atomic"
)

// Execution scope of a run. With the executor privilege drop active the server gives
// every task and every chat session an identity of its own (server/execscope.go).
// The Bash tool and the background tasks start through a shim that reads that
// identity from their environment, so the agent hands the environment of the run on
// from here: the server's hook names it for the run's directory.

var runScope atomic.Pointer[func(runDir string) []string]

// SetRunScope sets the function that names, as environment entries, the execution
// scope of the run whose working directory is runDir. An empty result means the run
// has none. nil removes the hook.
func SetRunScope(f func(runDir string) []string) {
	if f == nil {
		runScope.Store(nil)
		return
	}
	runScope.Store(&f)
}

var privateShellHygieneVars = []string{
	"HISTFILE=/dev/null",
	"HISTSIZE=0",
	"PYTHONDONTWRITEBYTECODE=1",
	"LESSHISTFILE=-",
	"NODE_REPL_HISTORY=",
	"SQLITE_HISTORY=/dev/null",
	"PYTHONHISTFILE=/dev/null",
	"PSQL_HISTORY=/dev/null",
	"MYSQL_HISTFILE=/dev/null",
	"REDISCLI_HISTFILE=/dev/null",
}

// scopedBashEnv returns env, the environment of the run's Bash subcommands, with the
// entries the scope hook names for runDir. They replace entries of env with the same
// name: a scope can only come from the hook.
func scopedBashEnv(env []string, runDir string) []string {
	var extra []string
	if privateModeEnabled() {
		extra = append(extra, privateShellHygieneVars...)
	}
	if hook := runScope.Load(); hook != nil {
		extra = append(extra, (*hook)(runDir)...)
	}
	if len(extra) == 0 {
		return env
	}
	replaced := make(map[string]bool, len(extra))
	for _, kv := range extra {
		name, _, _ := strings.Cut(kv, "=")
		replaced[name] = true
	}
	out := make([]string, 0, len(env)+len(extra))
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); !replaced[name] {
			out = append(out, kv)
		}
	}
	return append(out, extra...)
}
