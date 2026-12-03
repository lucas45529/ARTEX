//go:build !darwin && !freebsd && !netbsd && !openbsd && !linux

package main

import (
	"errors"
	"os"
)

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func readPassword(_ *os.File) ([]byte, error) {
	return nil, errors.New("interactive password prompt unsupported on this platform; use --passphrase-fd")
}
