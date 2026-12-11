//go:build !unix

package agent

import "os/exec"

func applyPiExecPriv(_ *exec.Cmd, _ string) {}

// SetPiExecPrivilege is a no-op on non-Unix targets.
func SetPiExecPrivilege(_ bool, _, _ uint32) {}

func killProcessGroup(pid int) {}
