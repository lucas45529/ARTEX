//go:build !windows

package server

import (
	"os"
	"syscall"
)

// openUploadFileNoFollow opens dest for writing without following a symlink at
// the final path component, closing the TOCTOU window after refuseUploadSymlink.
func openUploadFileNoFollow(dest string) (*os.File, error) {
	return os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
}

// handOffReadFlags opens a hand-off source without blocking on a FIFO or a device:
// what was opened is checked on the descriptor afterwards.
const handOffReadFlags = os.O_RDONLY | syscall.O_NONBLOCK

// hardLinkCount is the number of names the file behind info has.
func hardLinkCount(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
