//go:build windows

package server

import "os"

func openUploadFileNoFollow(dest string) (*os.File, error) {
	return os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
}

const handOffReadFlags = os.O_RDONLY

func hardLinkCount(os.FileInfo) uint64 { return 1 }
