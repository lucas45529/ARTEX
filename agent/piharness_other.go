//go:build !unix

package agent

import "os/exec"

func applyPiExecPriv(_ *exec.Cmd, _ string) {}

func killProcessGroup(pid int) {}
