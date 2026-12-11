//go:build unix

package agent

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var (
	piPrivMu         sync.RWMutex
	piPrivConfigured bool
	piPrivEnabled    bool
	piPrivUID        int
	piPrivGID        int
)

// SetPiExecPrivilege configures the privilege identity dropped to when spawning
// the Pi RPC subprocess from a root server process.
func SetPiExecPrivilege(enabled bool, uid, gid uint32) {
	piPrivMu.Lock()
	defer piPrivMu.Unlock()
	piPrivConfigured = true
	piPrivEnabled = enabled
	piPrivUID = int(uid)
	piPrivGID = int(gid)
}

func resetPiExecPrivilegeForTest() {
	piPrivMu.Lock()
	defer piPrivMu.Unlock()
	piPrivConfigured = false
	piPrivEnabled = false
	piPrivUID = 0
	piPrivGID = 0
}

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
	piPrivMu.RLock()
	configured := piPrivConfigured
	enabled := piPrivEnabled
	uidCfg := piPrivUID
	gidCfg := piPrivGID
	piPrivMu.RUnlock()
	if configured {
		if !enabled || uidCfg <= 0 || gidCfg <= 0 {
			return 0, 0, false
		}
		return uidCfg, gidCfg, true
	}

	rawUID := strings.TrimSpace(os.Getenv("ARTEX_EXEC_UID"))
	if rawUID != "" {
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

	if os.Geteuid() == 0 {
		return 10001, 10001, true
	}
	return 0, 0, false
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
