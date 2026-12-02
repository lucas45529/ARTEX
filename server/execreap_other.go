//go:build !linux

package server

import "errors"

// Without the privilege drop (Linux only) agent processes carry no scope gid, so
// there is nothing to tell apart and nothing is reaped.
func listExecProcs(uid uint32) ([]execProc, error) {
	return nil, errors.New("the process table is not available on this platform")
}

func killExecProc(p execProc, uid uint32) bool { return false }
