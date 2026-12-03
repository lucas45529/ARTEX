package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

type fakeBlockStore struct {
	rules []db.AssetInterceptRule
}

func (f fakeBlockStore) BlockRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	return f.rules, nil
}
func (fakeBlockStore) ActivePins(db.TargetScopeRef, string, int) ([]*db.TargetPin, error) {
	return nil, nil
}
func (fakeBlockStore) Exemptions() ([]db.TargetExemption, string, error) {
	return nil, "d0", nil
}
func (fakeBlockStore) LogDecision(db.TargetDecision) error { return nil }

// startFakeSOCKS5Upstream accepts SOCKS5 CONNECT requests, records the requested
// ATYP/host/port, and echoes "upstream-ok" before closing.
func startFakeSOCKS5Upstream(t *testing.T) (addr string, seen *[]string, mu *sync.Mutex) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var m sync.Mutex
	var reqs []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					host = net.IP(ip[:]).String()
				case 0x03:
					var ln [1]byte
					_, _ = io.ReadFull(conn, ln[:])
					b := make([]byte, ln[0])
					_, _ = io.ReadFull(conn, b)
					host = string(b)
				case 0x04:
					var ip [16]byte
					_, _ = io.ReadFull(conn, ip[:])
					host = net.IP(ip[:]).String()
				}
				var p [2]byte
				_, _ = io.ReadFull(conn, p[:])
				port := binary.BigEndian.Uint16(p[:])
				m.Lock()
				reqs = append(reqs, net.JoinHostPort(host, strconv.Itoa(int(port))))
				m.Unlock()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_, _ = conn.Write([]byte("upstream-ok"))
			}(c)
		}
	}()
	return ln.Addr().String(), &reqs, &m
}

func TestTransparentDialTargetEnforcesUpstreamAndLoopguardAndTargetGate(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})

	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	consoleLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer consoleLn.Close()
	tr.SetOwnListener(consoleLn.Addr().String())
	consolePort := consoleLn.Addr().(*net.TCPAddr).Port

	ic := intercept.New(nil)
	s := &transparentServer{
		t: tr,
		cfg: TransparentTCPConfig{
			DialTimeout: 2 * time.Second,
			PaceTimeout: 2 * time.Second,
			DialContext: tr.guardDial(ic.DialSOCKS5),
		}.withDefaults(),
		stop: make(chan struct{}),
	}

	// 1. No upstream -> fail closed in private mode.
	if _, err := s.dialTarget("192.0.2.10:80"); err == nil {
		t.Fatal("transparent dialTarget without upstream must fail closed in private mode")
	}

	// 2. HTTP upstream -> unsupported for raw transparent TCP in private mode.
	if err := tr.SetUpstreamProxy("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.dialTarget("192.0.2.10:80"); err == nil {
		t.Fatal("transparent dialTarget with http:// upstream must fail closed in private mode")
	}

	// 3. socks5h:// upstream -> lexical loopguard blocks own listener, allowed IP routes via dialSOCKS5.
	upAddr, seen, mu := startFakeSOCKS5Upstream(t)
	if err := tr.SetUpstreamProxy("socks5h://" + upAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := s.dialTarget(net.JoinHostPort("127.0.0.1", strconv.Itoa(consolePort))); !errors.Is(err, ErrOwnListener) {
		t.Fatalf("dialTarget to own listener err = %v, want ErrOwnListener", err)
	}
	conn, err := s.dialTarget("198.51.100.7:8443")
	if err != nil {
		t.Fatalf("transparent dialTarget via socks5h upstream failed: %v", err)
	}
	buf := make([]byte, len("upstream-ok"))
	_, _ = io.ReadFull(conn, buf)
	_ = conn.Close()
	if string(buf) != "upstream-ok" {
		t.Fatalf("got %q from upstream, want upstream-ok", buf)
	}
	mu.Lock()
	gotSeen := append([]string(nil), (*seen)...)
	mu.Unlock()
	if len(gotSeen) != 1 || gotSeen[0] != "198.51.100.7:8443" {
		t.Fatalf("upstream saw %v, want [198.51.100.7:8443]", gotSeen)
	}
}

func TestSOCKS5WithUpstreamEnforcesLoopguardAndTargetGate(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})

	t.Setenv("ARTEX_PRIVATE_MODE", "1")

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	consoleLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer consoleLn.Close()
	tr.SetOwnListener(consoleLn.Addr().String())
	consolePort := consoleLn.Addr().(*net.TCPAddr).Port

	upAddr, seen, mu := startFakeSOCKS5Upstream(t)
	if err := tr.SetUpstreamProxy("socks5h://" + upAddr); err != nil {
		t.Fatal(err)
	}

	var dialGateCalls atomic.Int32
	socksAddr, err := tr.StartSOCKS5(SOCKS5Config{
		Addr: "127.0.0.1:0",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialGateCalls.Add(1)
			host, _, _ := net.SplitHostPort(addr)
			if host == "blocked.example" {
				return nil, errors.New("blocked by target gate")
			}
			return intercept.PinnedDialer("socks5", false)(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Own listener must be refused by lexical loopguard even with socks5h:// upstream.
	c1, rep1 := socks5DialNoAuth(t, socksAddr, "localhost", consolePort)
	_ = c1.Close()
	if rep1 != socks5RepNotAllowed {
		t.Fatalf("SOCKS5 CONNECT localhost:<consolePort> with upstream rep = 0x%02x, want 0x%02x", rep1, socks5RepNotAllowed)
	}

	// Target gate must run before dialSOCKS5.
	c2, rep2 := socks5DialNoAuth(t, socksAddr, "blocked.example", 443)
	_ = c2.Close()
	if rep2 == socks5RepSuccess {
		t.Fatal("SOCKS5 CONNECT to gate-blocked domain succeeded")
	}

	// Allowed domain goes through target gate AND dialSOCKS5 via ATYP=0x03 without local DNS.
	c3, rep3 := socks5DialNoAuth(t, socksAddr, "hidden-target.onion", 80)
	if rep3 != socks5RepSuccess {
		t.Fatalf("SOCKS5 CONNECT hidden-target.onion rep = 0x%02x, want 0x00", rep3)
	}
	buf := make([]byte, len("upstream-ok"))
	_, _ = io.ReadFull(c3, buf)
	_ = c3.Close()
	if string(buf) != "upstream-ok" {
		t.Fatalf("got %q, want upstream-ok", buf)
	}
	if dialGateCalls.Load() < 2 {
		t.Fatalf("target gate DialContext called %d times, want >= 2", dialGateCalls.Load())
	}
	mu.Lock()
	gotSeen := append([]string(nil), (*seen)...)
	mu.Unlock()
	if len(gotSeen) != 1 || gotSeen[0] != "hidden-target.onion:80" {
		t.Fatalf("upstream SOCKS5h saw %v, want [hidden-target.onion:80]", gotSeen)
	}
}
