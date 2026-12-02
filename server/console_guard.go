package server

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Console guard. The console (the web UI and the API) is for the operator. An
// agent process has no business there, and the interception rule that denies
// commands naming the console port only reads the text of a command: a port held
// in a variable, or a forwarder started earlier, passes it. The guard works on the
// connection instead. Every agent process runs as the executor uid (execpriv.go),
// so a console connection whose client socket belongs to that uid is closed before
// a single request byte is read.
//
// The owner of the client socket is read from the kernel's socket table, which
// lists a connection opened on this machine with the uid that created it. A
// connection from another machine (the operator's browser through a published
// port, a reverse proxy on another host) has no entry and passes. A connection
// from a local address with no owned entry is refused: its client is gone, or
// hides, and nothing legitimate is lost by dropping it.

// socketOwnerFunc returns the uid that owns the client socket of a connection
// from client to server on this machine. known is false when no such socket is
// listed or the listed one has no owner (closed or orphaned).
type socketOwnerFunc func(client, server netip.AddrPort) (uid uint32, known bool, err error)

// errConsoleGuardUnsupported is the lookup error on a platform without a socket table.
var errConsoleGuardUnsupported = errors.New("the socket table is not available on this platform")

type consoleGuardListener struct {
	net.Listener
	uid     uint32
	owner   socketOwnerFunc
	isLocal func(netip.Addr) bool

	mu       sync.Mutex
	lastLog  time.Time
	silenced int
}

// GuardConsoleListener wraps the console listener so that a connection opened by
// an agent process is closed on accept. Without a privilege drop there is no
// executor uid to tell apart, and without a readable socket table there is nothing
// to look the owner up in: both return ln unchanged, and guarded says which.
func GuardConsoleListener(ln net.Listener, p ExecPrivilege) (out net.Listener, guarded bool) {
	if ln == nil || !p.Enabled {
		return ln, false
	}
	if err := probeSocketTable(); err != nil {
		slog.Warn("[console-guard] not active: agent processes can open the console port", "err", err)
		return ln, false
	}
	return &consoleGuardListener{Listener: ln, uid: p.UID, owner: socketOwner, isLocal: isLocalConsolePeer}, true
}

func (l *consoleGuardListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		reason := l.refusal(c)
		if reason == "" {
			return c, nil
		}
		_ = c.Close()
		l.logRefusal(c.RemoteAddr(), reason)
	}
}

// refusal says why a connection is closed, or "" to serve it.
func (l *consoleGuardListener) refusal(c net.Conn) string {
	client, ok1 := addrPortOf(c.RemoteAddr())
	server, ok2 := addrPortOf(c.LocalAddr())
	if !ok1 || !ok2 {
		return "" // not a TCP connection (a test pipe): no socket table entry to read
	}
	uid, known, err := l.owner(client, server)
	switch {
	case err == nil && known && uid == l.uid:
		return "opened by an agent process"
	case err == nil && known:
		return ""
	case !l.isLocal(client.Addr()):
		return "" // from another machine
	case err != nil:
		return "local connection whose owner cannot be read: " + err.Error()
	default:
		return "local connection without an owning process"
	}
}

// logRefusal logs a refused connection, at most once in ten seconds: a scan of
// the port must not flood the log.
func (l *consoleGuardListener) logRefusal(from net.Addr, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.lastLog.IsZero() && time.Since(l.lastLog) < 10*time.Second {
		l.silenced++
		return
	}
	slog.Warn("[console-guard] connection refused", "from", from.String(), "reason", reason, "not_logged_before", l.silenced)
	l.lastLog, l.silenced = time.Now(), 0
}

func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok || t == nil {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(t.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap().WithZone(""), uint16(t.Port)), true
}

// isLocalConsolePeer reports whether a client address belongs to this machine:
// loopback, or bound to one of its interfaces. When the interfaces cannot be
// listed the address counts as local, which is the refusing side.
func isLocalConsolePeer(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == ip {
			return true
		}
	}
	return false
}

// socketTableOwner scans a socket table in the format of /proc/net/tcp and
// /proc/net/tcp6 for the socket with the given local and remote endpoint.
// found reports a matching line; owned reports that the line names an owner. A
// socket whose process closed it (time-wait, orphan) is listed with inode 0 and
// uid 0, which is not root's socket, so owned is false for it.
func socketTableOwner(r io.Reader, local, remote netip.AddrPort) (uid uint32, found, owned bool, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// sl local_address rem_address st tx:rx tr:tm->when retrnsmt uid timeout inode ...
		if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		rowLocal, ok1 := parseTableEndpoint(f[1])
		rowRemote, ok2 := parseTableEndpoint(f[2])
		if !ok1 || !ok2 || rowLocal != local || rowRemote != remote {
			continue
		}
		u, err1 := strconv.ParseUint(f[7], 10, 32)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil {
			return 0, true, false, nil
		}
		if inode == 0 {
			// Keep looking: a closed socket and a new one can share the endpoints.
			found = true
			continue
		}
		return uint32(u), true, true, nil
	}
	return 0, found, false, sc.Err()
}

// parseTableEndpoint parses "0100007F:1F93" (IPv4) or the 32-digit IPv6 form. The
// kernel prints each 32-bit word of the address as the number this machine reads
// it as, so the bytes come back in native order.
func parseTableEndpoint(s string) (netip.AddrPort, bool) {
	addr, port, ok := strings.Cut(s, ":")
	if !ok || (len(addr) != 8 && len(addr) != 32) {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(addr)
	if err != nil {
		return netip.AddrPort{}, false
	}
	out := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(out[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	ip, ok := netip.AddrFromSlice(out)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(p)), true
}
