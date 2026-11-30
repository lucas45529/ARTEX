//go:build !unix

package server

import "github.com/Autumn-27/artex/agent"

// Without unix credentials there are no execution scopes: the privilege drop is never
// enabled here, and every run keeps the privilege it has.

func (p ExecPrivilege) forDir(dir string) (ExecPrivilege, error) { return p, nil }

func (p ExecPrivilege) forRun(ri agent.RunInfo) (ExecPrivilege, error) { return p, nil }

func withScopeEnv(p ExecPrivilege, env map[string]string) map[string]string { return env }

func (p ExecPrivilege) dropTaskScope(taskID string) error { return nil }
