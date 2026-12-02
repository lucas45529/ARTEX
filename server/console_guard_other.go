//go:build !linux

package server

import "net/netip"

// Without a kernel socket table there is no owner to look up. The privilege drop
// the guard builds on is Linux-only as well (execpriv_other.go).
func probeSocketTable() error { return errConsoleGuardUnsupported }

func socketOwner(client, server netip.AddrPort) (uint32, bool, error) {
	return 0, false, errConsoleGuardUnsupported
}
