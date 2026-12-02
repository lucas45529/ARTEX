package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// tableEndpoint renders an endpoint the way the kernel prints it on this machine.
func tableEndpoint(ap netip.AddrPort, v6 bool) string {
	raw := ap.Addr().AsSlice()
	if v6 && ap.Addr().Is4() {
		m := netip.AddrFrom16(ap.Addr().As16())
		raw = m.AsSlice()
	}
	var b strings.Builder
	for i := 0; i < len(raw); i += 4 {
		fmt.Fprintf(&b, "%08X", binary.NativeEndian.Uint32(raw[i:]))
	}
	return fmt.Sprintf("%s:%04X", b.String(), ap.Port())
}

func tableLine(local, remote netip.AddrPort, v6 bool, state string, uid uint32, inode uint64) string {
	return fmt.Sprintf("   3: %s %s %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 20 4 30 10 -1",
		tableEndpoint(local, v6), tableEndpoint(remote, v6), state, uid, inode)
}

const tableHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"

func TestSocketTableOwner(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:40000")
	server := netip.MustParseAddrPort("127.0.0.1:8787")
	other := netip.MustParseAddrPort("127.0.0.1:40001")
	client6 := netip.MustParseAddrPort("[::1]:40000")
	server6 := netip.MustParseAddrPort("[::1]:8787")
	listen := tableLine(netip.MustParseAddrPort("0.0.0.0:8787"), netip.MustParseAddrPort("0.0.0.0:0"), false, "0A", 0, 11)
	// The server's own end of the connection: same endpoints, the other way round.
	accepted := tableLine(server, client, false, "01", 0, 12)

	cases := []struct {
		name          string
		lines         []string
		local, remote netip.AddrPort
		uid           uint32
		found, owned  bool
	}{
		{"executor socket", []string{listen, accepted, tableLine(client, server, false, "01", 10001, 77)}, client, server, 10001, true, true},
		{"root socket", []string{listen, tableLine(client, server, false, "01", 0, 78)}, client, server, 0, true, true},
		{"only the server's end is listed", []string{listen, accepted}, client, server, 0, false, false},
		{"another client port", []string{tableLine(other, server, false, "01", 10001, 77)}, client, server, 0, false, false},
		{"another server port", []string{tableLine(client, netip.MustParseAddrPort("127.0.0.1:8788"), false, "01", 10001, 77)}, client, server, 0, false, false},
		{"another client address", []string{tableLine(netip.MustParseAddrPort("127.0.0.2:40000"), server, false, "01", 10001, 77)}, client, server, 0, false, false},
		{"time-wait socket has no owner", []string{tableLine(client, server, false, "06", 0, 0)}, client, server, 0, true, false},
		{"orphan first, live socket after it", []string{tableLine(client, server, false, "06", 0, 0), tableLine(client, server, false, "01", 10001, 79)}, client, server, 10001, true, true},
		{"IPv4 through an IPv6 socket", []string{tableLine(client, server, true, "01", 10001, 80)}, client, server, 10001, true, true},
		{"IPv6", []string{tableLine(client6, server6, true, "01", 10001, 81)}, client6, server6, 10001, true, true},
		{"IPv6 does not match IPv4", []string{tableLine(client6, server6, true, "01", 10001, 81)}, client, server, 0, false, false},
		{"empty table", nil, client, server, 0, false, false},
		{"damaged lines are skipped", []string{"garbage", "   1: zz:zz yy:yy 01", tableLine(client, server, false, "01", 10001, 82)}, client, server, 10001, true, true},
		{"unreadable uid is no owner", []string{strings.Replace(tableLine(client, server, false, "01", 10001, 83), "10001", "x", 1)}, client, server, 0, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			table := tableHeader + "\n" + strings.Join(c.lines, "\n") + "\n"
			uid, found, owned, err := socketTableOwner(strings.NewReader(table), c.local, c.remote)
			if err != nil {
				t.Fatal(err)
			}
			if uid != c.uid || found != c.found || owned != c.owned {
				t.Fatalf("got uid %d found %v owned %v, want uid %d found %v owned %v", uid, found, owned, c.uid, c.found, c.owned)
			}
		})
	}
}

// A line as a little-endian kernel prints it, so the byte order is pinned by a
// literal and not only by the helper above.
func TestParseTableEndpointLiteral(t *testing.T) {
	var probe [4]byte
	binary.NativeEndian.PutUint32(probe[:], 1)
	if probe[0] != 1 {
		t.Skip("big-endian machine")
	}
	for in, want := range map[string]string{
		"0100007F:1F93":                         "127.0.0.1:8083",
		"020011AC:2253":                         "172.17.0.2:8787",
		"0000000000000000FFFF00000100007F:2253": "127.0.0.1:8787",
		"00000000000000000000000001000000:2253": "[::1]:8787",
	} {
		got, ok := parseTableEndpoint(in)
		if !ok || got != netip.MustParseAddrPort(want) {
			t.Errorf("parseTableEndpoint(%q) = %v %v, want %s", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "0100007F", "0100007F:", "0100007:1F93", "0100007G:1F93", "0100007F:1F933", "0100007F0100007F:1F93"} {
		if got, ok := parseTableEndpoint(bad); ok {
			t.Errorf("parseTableEndpoint(%q) = %v, want refused", bad, got)
		}
	}
}

// guardFixture is a guarded loopback listener whose socket owner the test names.
type guardFixture struct {
	ln    net.Listener
	owner socketOwnerFunc
	local bool
	mu    sync.Mutex // the lookup runs in the accepting goroutine
	asked []netip.AddrPort
}

// lookups returns the address pairs the guard asked the socket table for.
func (f *guardFixture) lookups() []netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]netip.AddrPort(nil), f.asked...)
}

func newGuardFixture(t *testing.T) *guardFixture {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &guardFixture{local: true}
	f.ln = &consoleGuardListener{Listener: inner, uid: DefaultExecUID,
		owner: func(c, s netip.AddrPort) (uint32, bool, error) {
			f.mu.Lock()
			f.asked = append(f.asked, c, s)
			f.mu.Unlock()
			return f.owner(c, s)
		},
		isLocal: func(netip.Addr) bool { return f.local }}
	t.Cleanup(func() { inner.Close() })
	return f
}

// dial opens one connection, lets the guard decide, and reports whether the
// server side got it. A refused connection is closed, so the client reads EOF or
// a reset; a served one gets the greeting.
func (f *guardFixture) dial(t *testing.T) (served bool) {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	go func() {
		// A refused connection leaves this waiting; the fixture's cleanup ends it.
		if c, err := f.ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("tcp", f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(c, buf)
		read <- err
	}()
	select {
	case sc := <-accepted:
		defer sc.Close()
		if _, err := sc.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		if err := <-read; err != nil || string(buf) != "hi" {
			t.Fatalf("served connection carried %q, %v", buf, err)
		}
		return true
	case err := <-read:
		var ne net.Error
		if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("refused connection was left open (read %q, err %v)", buf, err)
		}
		return false
	}
}

func TestConsoleGuardListener(t *testing.T) {
	owned := func(uid uint32) socketOwnerFunc {
		return func(netip.AddrPort, netip.AddrPort) (uint32, bool, error) { return uid, true, nil }
	}
	unknown := func(netip.AddrPort, netip.AddrPort) (uint32, bool, error) { return 0, false, nil }
	broken := func(netip.AddrPort, netip.AddrPort) (uint32, bool, error) {
		return 0, false, errors.New("table unreadable")
	}
	cases := []struct {
		name   string
		owner  socketOwnerFunc
		local  bool
		served bool
	}{
		{"agent process", owned(DefaultExecUID), true, false},
		{"agent process, address not counted as local", owned(DefaultExecUID), false, false},
		{"root on this machine", owned(0), true, true},
		{"another user on this machine", owned(1000), true, true},
		{"the uid next to the executor", owned(DefaultExecUID + 1), true, true},
		{"another machine", unknown, false, true},
		{"local, client gone", unknown, true, false},
		{"local, table unreadable", broken, true, false},
		{"another machine, table unreadable", broken, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGuardFixture(t)
			f.owner, f.local = c.owner, c.local
			if got := f.dial(t); got != c.served {
				t.Fatalf("served = %v, want %v", got, c.served)
			}
			// The lookup names the client end first and the server end second.
			if asked := f.lookups(); len(asked) != 2 || asked[1].Port() != uint16(f.ln.Addr().(*net.TCPAddr).Port) || asked[0].Port() == asked[1].Port() {
				t.Fatalf("lookup asked for %v, want client then server %s", asked, f.ln.Addr())
			}
		})
	}
}

// After a refused connection the listener keeps serving: the next one from the
// operator gets through.
func TestConsoleGuardServesAfterRefusal(t *testing.T) {
	f := newGuardFixture(t)
	n := 0
	f.owner = func(netip.AddrPort, netip.AddrPort) (uint32, bool, error) {
		n++
		if n <= 3 {
			return DefaultExecUID, true, nil
		}
		return 0, true, nil
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := f.ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	for i := 0; i < 4; i++ {
		c, err := net.Dial("tcp", f.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("no connection served after three refused ones")
	}
	if n != 4 {
		t.Fatalf("owner looked up %d times, want 4", n)
	}
}

func TestGuardConsoleListenerNeedsPrivilegeDrop(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	if ln, guarded := GuardConsoleListener(inner, ExecPrivilege{}); guarded || ln != inner {
		t.Fatalf("without a privilege drop the listener must stay as it is (guarded %v)", guarded)
	}
	if ln, guarded := GuardConsoleListener(nil, ExecPrivilege{Enabled: true, UID: DefaultExecUID}); guarded || ln != nil {
		t.Fatal("a nil listener stays nil")
	}
	ln, guarded := GuardConsoleListener(inner, ExecPrivilege{Enabled: true, UID: DefaultExecUID})
	if supported := probeSocketTable() == nil; guarded != supported {
		t.Fatalf("guarded = %v, socket table readable = %v", guarded, supported)
	}
	if _, wrapped := ln.(*consoleGuardListener); wrapped != guarded {
		t.Fatalf("wrapped = %v, guarded = %v", wrapped, guarded)
	}
}
