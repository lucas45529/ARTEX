//go:build linux

package server

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// listExecProcs lists the processes whose real uid is uid, from /proc. Zombies are
// left out: there is nothing left of them to stop.
func listExecProcs(uid uint32) ([]execProc, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []execProc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		if p, ok := readExecProc(pid, uid); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// readExecProc reads one process and reports whether it is a live process of uid.
func readExecProc(pid int, uid uint32) (execProc, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return execProc{}, false
	}
	p := execProc{PID: pid}
	var realUID uint64
	var haveUID, haveGID bool
	for _, line := range strings.Split(string(status), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		switch key {
		case "Name":
			p.Comm = strings.TrimSpace(rest)
		case "State":
			if len(f) > 0 && f[0] == "Z" {
				return execProc{}, false
			}
		case "Uid":
			if len(f) > 0 {
				realUID, err = strconv.ParseUint(f[0], 10, 32)
				haveUID = err == nil
			}
		case "Gid":
			if len(f) > 0 {
				g, err := strconv.ParseUint(f[0], 10, 32)
				p.GID, haveGID = uint32(g), err == nil
			}
		}
	}
	if !haveUID || !haveGID || uint32(realUID) != uid {
		return execProc{}, false
	}
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return execProc{}, false
	}
	// The command name in parentheses may hold spaces and parentheses: the fields
	// are counted from the last one. starttime is field 22, the 20th after it.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return execProc{}, false
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 20 {
		return execProc{}, false
	}
	if p.Start, err = strconv.ParseUint(f[19], 10, 64); err != nil {
		return execProc{}, false
	}
	return p, true
}

// killExecProc kills p when the pid still names the process that was listed: the
// same uid, gid and start time. A pid that was reused in between is another
// process and stays.
func killExecProc(p execProc, uid uint32) bool {
	cur, ok := readExecProc(p.PID, uid)
	if !ok || cur.GID != p.GID || cur.Start != p.Start {
		return false
	}
	return syscall.Kill(p.PID, syscall.SIGKILL) == nil
}
