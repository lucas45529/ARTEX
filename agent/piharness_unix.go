//go:build unix

package agent

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func applyPiExecPriv(cmd *exec.Cmd, runDir string) {
	if cmd == nil {
		return
	}
	attr := &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 {
		if uid, gid, ok := parsePiExecIDs(); ok {
			_ = chownTree(runDir, uid, gid)
			attr.Credential = &syscall.Credential{
				Uid:    uint32(uid),
				Gid:    uint32(gid),
				Groups: []uint32{uint32(gid)},
			}
		}
	}
	cmd.SysProcAttr = attr
}

func parsePiExecIDs() (int, int, bool) {
	rawUID := strings.TrimSpace(os.Getenv("ARTEX_EXEC_UID"))
	if rawUID == "" {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(rawUID)
	if err != nil || uid <= 0 {
		return 0, 0, false
	}
	gid := uid
	if rawGID := strings.TrimSpace(os.Getenv("ARTEX_EXEC_GID")); rawGID != "" {
		if g, err := strconv.Atoi(rawGID); err == nil && g > 0 {
			gid = g
		}
	}
	return uid, gid, true
}

func chownTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	})
}

func killProcessGroup(pid int) {
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
