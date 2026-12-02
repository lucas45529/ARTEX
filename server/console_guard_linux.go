//go:build linux

package server

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
)

// socketTables are the kernel's TCP socket tables of this network namespace. A
// client that opened an IPv6 socket to an IPv4 address is listed in the second.
var socketTables = []string{"/proc/net/tcp", "/proc/net/tcp6"}

// probeSocketTable reports whether the IPv4 table can be read at all.
func probeSocketTable() error {
	f, err := os.Open(socketTables[0])
	if err != nil {
		return err
	}
	return f.Close()
}

// socketOwner looks the client socket up in the socket tables: its local end is
// the client address and its remote end the server address.
func socketOwner(client, server netip.AddrPort) (uint32, bool, error) {
	read := 0
	for _, path := range socketTables {
		f, err := os.Open(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // no IPv6 in this kernel
			}
			return 0, false, err
		}
		uid, _, owned, err := socketTableOwner(f, client, server)
		_ = f.Close()
		if err != nil {
			return 0, false, err
		}
		read++
		if owned {
			return uid, true, nil
		}
	}
	if read == 0 {
		return 0, false, errConsoleGuardUnsupported
	}
	return 0, false, nil
}
