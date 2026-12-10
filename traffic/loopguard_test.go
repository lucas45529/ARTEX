package traffic

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// countingListener accepts connections, counts them and echoes the bytes back.
func countingListener(t *testing.T, network, addr string, accepted *atomic.Int32) (net.Listener, error) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln, nil
}

// consoleStub stands in for the console: one port, reachable on every address
// in hosts, and one counter over all of them. A refused destination must leave
// the counter at zero.
type consoleStub struct {
	port     int
	hosts    []string // host forms as a client writes them
	accepted *atomic.Int32
}

func startConsoleStub(t *testing.T) consoleStub {
	t.Helper()
	s := consoleStub{accepted: &atomic.Int32{}}
	ln, err := countingListener(t, "tcp4", "127.0.0.1:0", s.accepted)
	if err != nil {
		t.Fatalf("listen console stand-in: %v", err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	s.hosts = []string{"127.0.0.1", "localhost"}
	if _, err := countingListener(t, "tcp6", net.JoinHostPort("::1", strconv.Itoa(s.port)), s.accepted); err == nil {
		s.hosts = append(s.hosts, "::1")
	} else {
		t.Logf("no IPv6 loopback on this host, skipping [::1]: %v", err)
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() {
			continue
		}
		if _, err := countingListener(t, "tcp4", net.JoinHostPort(ipn.IP.String(), strconv.Itoa(s.port)), s.accepted); err == nil {
			s.hosts = append(s.hosts, ipn.IP.String())
			break
		}
	}
	if len(s.hosts) < 4 {
		t.Logf("console stand-in reachable on %v only (no machine interface address or no IPv6 loopback bindable)", s.hosts)
	}
	return s
}

func (s consoleStub) addr() string { return "127.0.0.1:" + strconv.Itoa(s.port) }

// hostPort writes host and port the way a client puts them into a request.
func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// connectVia sends CONNECT through the proxy at proxyAddr and returns the
// status code it answers with.
func connectVia(t *testing.T, proxyAddr, target string) int {
	t.Helper()
	status, err := connectStatus(proxyAddr, target)
	if err != nil {
		t.Fatalf("CONNECT %s via %s: %v", target, proxyAddr, err)
	}
	return status
}

func connectStatus(proxyAddr, target string) (int, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

// getVia sends a plain-HTTP GET for rawURL through the proxy and returns the
// status code. The client does not exempt loopback from the proxy.
func getVia(t *testing.T, proxyURL, rawURL string) int {
	t.Helper()
	pu, _ := url.Parse(proxyURL)
	c := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
	}
	resp, err := c.Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s via %s: %v", rawURL, proxyURL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// stubLookup replaces the guard's resolver for one test.
func stubLookup(t *testing.T, fn func(host string) []netip.Addr) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	prev := guardLookup
	guardLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		calls.Add(1)
		if a := fn(host); a != nil {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { guardLookup = prev })
	return &calls
}

func rebindTo(m map[string]string) func(host string) []netip.Addr {
	return func(host string) []netip.Addr {
		if ip, ok := m[host]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}
		}
		return nil
	}
}

func waitZero(t *testing.T, accepted *atomic.Int32, what string) {
	t.Helper()
	// A refusal must leave no connection behind. Give a late accept time to show.
	time.Sleep(150 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("%s: console stand-in saw %d connection(s), want 0", what, n)
	}
}

func TestLoopGuardHTTPProxyRefusesConsole(t *testing.T) {
	console := startConsoleStub(t)
	tr, _, proxyURL := startProxy(t)
	tr.SetOwnListener(console.addr())
	proxyAddr := proxyURL[len("http://"):]

	// Positive control: another loopback port stays reachable through the same
	// proxy, so the refusals below are not a blanket loopback ban.
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()
	if got := getVia(t, proxyURL, other.URL+"/"); got != http.StatusOK {
		t.Fatalf("control GET to another loopback port: status %d, want 200", got)
	}
	if otherHits.Load() != 1 {
		t.Fatalf("control GET reached the other port %d times, want 1", otherHits.Load())
	}
	otherHost := other.Listener.Addr().String()
	if got := connectVia(t, proxyAddr, otherHost); got != http.StatusOK {
		t.Fatalf("control CONNECT to another loopback port: status %d, want 200", got)
	}

	for _, host := range console.hosts {
		target := hostPort(host, console.port)
		t.Run("GET "+target, func(t *testing.T) {
			if got := getVia(t, proxyURL, "http://"+target+"/"); got != http.StatusForbidden {
				t.Fatalf("GET status = %d, want 403", got)
			}
		})
		t.Run("CONNECT "+target, func(t *testing.T) {
			if got := connectVia(t, proxyAddr, target); got != http.StatusForbidden {
				t.Fatalf("CONNECT status = %d, want 403", got)
			}
		})
	}
	waitZero(t, console.accepted, "HTTP proxy")
}

func TestLoopGuardHTTPProxyRefusesNameResolvingToLoopback(t *testing.T) {
	console := startConsoleStub(t)
	stubLookup(t, rebindTo(map[string]string{"rebind.invalid": "127.0.0.1"}))
	tr, _, proxyURL := startProxy(t)
	tr.SetOwnListener(console.addr())
	proxyAddr := proxyURL[len("http://"):]

	target := hostPort("rebind.invalid", console.port)
	if got := getVia(t, proxyURL, "http://"+target+"/"); got != http.StatusForbidden {
		t.Fatalf("GET status = %d, want 403", got)
	}
	if got := connectVia(t, proxyAddr, target); got != http.StatusForbidden {
		t.Fatalf("CONNECT status = %d, want 403", got)
	}
	waitZero(t, console.accepted, "HTTP proxy, resolving name")
}

// The proxy's own listeners (recording proxy, SOCKS5) are never a destination,
// whichever front end the request arrives on.
func TestLoopGuardOwnPortsRefused(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	proxyAddr := proxyURL[len("http://"):]
	socksAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{proxyAddr, socksAddr} {
		if got := connectVia(t, proxyAddr, target); got != http.StatusForbidden {
			t.Fatalf("CONNECT via HTTP proxy to its own listener %s: status %d, want 403", target, got)
		}
		if got := getVia(t, proxyURL, "http://"+target+"/"); got != http.StatusForbidden {
			t.Fatalf("GET via HTTP proxy to its own listener %s: status %d, want 403", target, got)
		}
		h, p, _ := net.SplitHostPort(target)
		port, _ := strconv.Atoi(p)
		c, rep := socks5DialNoAuth(t, socksAddr, h, port)
		_ = c.Close()
		if rep != socks5RepNotAllowed {
			t.Fatalf("CONNECT via SOCKS5 to its own listener %s: rep 0x%02x, want 0x%02x", target, rep, socks5RepNotAllowed)
		}
	}
}

// With an upstream proxy the name must go to that proxy unresolved, so the
// guard may not resolve it locally. Literal addresses and localhost are still
// refused without any lookup.
func TestLoopGuardHTTPProxyDoesNotResolveWithUpstream(t *testing.T) {
	console := startConsoleStub(t)
	lookups := stubLookup(t, rebindTo(map[string]string{"rebind.invalid": "127.0.0.1"}))
	tr, _, proxyURL := startProxy(t)
	tr.SetOwnListener(console.addr())
	// Nothing listens on port 1: the name is never dialed, only passed on.
	if err := tr.SetUpstreamProxy("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyURL[len("http://"):]

	// The outcome is the dead upstream's business; only the lookup count matters.
	_, _ = connectStatus(proxyAddr, hostPort("rebind.invalid", console.port))
	if n := lookups.Load(); n != 0 {
		t.Fatalf("guard resolved a name locally with an upstream proxy set (%d lookups); the name must reach the proxy unresolved", n)
	}
	for _, host := range []string{"127.0.0.1", "localhost"} {
		if got := connectVia(t, proxyAddr, hostPort(host, console.port)); got != http.StatusForbidden {
			t.Fatalf("CONNECT %s with upstream set: status %d, want 403", host, got)
		}
	}
	if n := lookups.Load(); n != 0 {
		t.Fatalf("guard looked up a literal address or localhost (%d lookups)", n)
	}
	waitZero(t, console.accepted, "HTTP proxy with upstream")
}

func TestLoopGuardSOCKS5RefusesConsole(t *testing.T) {
	console := startConsoleStub(t)
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetOwnListener(console.addr())
	socksAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	// Positive control in the same run.
	otherHits := &atomic.Int32{}
	otherLn, err := countingListener(t, "tcp4", "127.0.0.1:0", otherHits)
	if err != nil {
		t.Fatal(err)
	}
	otherPort := otherLn.Addr().(*net.TCPAddr).Port
	c, rep := socks5DialNoAuth(t, socksAddr, "127.0.0.1", otherPort)
	if rep != socks5RepSuccess {
		t.Fatalf("control CONNECT to another loopback port: rep 0x%02x, want 0x00", rep)
	}
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("control relay: %q, %v", buf, err)
	}
	_ = c.Close()

	for _, host := range console.hosts {
		t.Run(host, func(t *testing.T) {
			c, rep := socks5DialNoAuth(t, socksAddr, host, console.port)
			_ = c.Close()
			if rep != socks5RepNotAllowed {
				t.Fatalf("CONNECT %s: rep 0x%02x, want 0x%02x (not allowed)", host, rep, socks5RepNotAllowed)
			}
		})
	}
	waitZero(t, console.accepted, "SOCKS5")
}

func TestLoopGuardSOCKS5RefusesNameResolvingToLoopback(t *testing.T) {
	console := startConsoleStub(t)
	stubLookup(t, rebindTo(map[string]string{"rebind.invalid": "127.0.0.1"}))
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetOwnListener(console.addr())
	// The dialer stands in for the system resolver: it maps the name to loopback.
	socksAddr, err := tr.StartSOCKS5(SOCKS5Config{
		Addr: "127.0.0.1:0",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, _ := net.SplitHostPort(addr)
			if h == "rebind.invalid" {
				addr = net.JoinHostPort("127.0.0.1", p)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, rep := socks5DialNoAuth(t, socksAddr, "rebind.invalid", console.port)
	_ = c.Close()
	if rep != socks5RepNotAllowed {
		t.Fatalf("CONNECT rebind.invalid: rep 0x%02x, want 0x%02x (not allowed)", rep, socks5RepNotAllowed)
	}
	waitZero(t, console.accepted, "SOCKS5, resolving name")
}

// The name looked harmless when the guard resolved it, but the dial resolved it
// to the console (DNS rebinding between the two lookups). The connection that
// results is dropped without relaying a byte.
func TestLoopGuardSOCKS5RefusesRebindBetweenCheckAndDial(t *testing.T) {
	console := startConsoleStub(t)
	stubLookup(t, rebindTo(map[string]string{"flip.invalid": "192.0.2.1"}))
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetOwnListener(console.addr())
	socksAddr, err := tr.StartSOCKS5(SOCKS5Config{
		Addr: "127.0.0.1:0",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, _ := net.SplitHostPort(addr)
			if h == "flip.invalid" {
				addr = net.JoinHostPort("127.0.0.1", p)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, rep := socks5DialNoAuth(t, socksAddr, "flip.invalid", console.port)
	_ = c.Close()
	if rep != socks5RepNotAllowed {
		t.Fatalf("CONNECT flip.invalid: rep 0x%02x, want 0x%02x (not allowed)", rep, socks5RepNotAllowed)
	}
}

func TestLoopGuardTransparentRefusesConsole(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})

	console := startConsoleStub(t)
	otherHits := &atomic.Int32{}
	otherLn, err := countingListener(t, "tcp4", "127.0.0.1:0", otherHits)
	if err != nil {
		t.Fatal(err)
	}
	var dest atomic.Pointer[net.TCPAddr]
	dest.Store(otherLn.Addr().(*net.TCPAddr))

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetOwnListener(console.addr())
	listenAddr, err := tr.StartTransparentTCP(TransparentTCPConfig{
		Addr: "127.0.0.1:0",
		origDst: func(net.Conn) (net.IP, int, error) {
			d := dest.Load()
			return d.IP.To4(), d.Port, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Positive control: another loopback port is relayed.
	c, err := net.DialTimeout("tcp4", listenAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("control relay: %q, %v", buf, err)
	}
	_ = c.Close()

	dest.Store(console.consoleTCPAddr())
	c, err = net.DialTimeout("tcp4", listenAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("ping"))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("transparent relay to the console returned %d bytes (err %v), want a closed connection", n, err)
	}
	waitZero(t, console.accepted, "transparent")
}

func (s consoleStub) consoleTCPAddr() *net.TCPAddr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.port}
}

// The post-connect check on the recording proxy: a server connection that
// landed on an own listener is dropped, one on another port is left alone.
func TestLoopGuardSinkDropsServerConnToOwnListener(t *testing.T) {
	console := startConsoleStub(t)
	otherHits := &atomic.Int32{}
	otherLn, err := countingListener(t, "tcp4", "127.0.0.1:0", otherHits)
	if err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{}
	tr.SetOwnListener(console.addr())
	s := &sink{t: tr}

	dialInto := func(addr string) (net.Conn, *mproxy.ConnContext) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return c, &mproxy.ConnContext{ServerConn: &mproxy.ServerConn{Conn: c}}
	}

	c, cc := dialInto(otherLn.Addr().String())
	s.ServerConnected(cc)
	_, _ = c.Write([]byte("ok"))
	buf := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("control: connection to another loopback port was dropped: %v", err)
	}
	_ = c.Close()

	c, cc = dialInto(console.addr())
	s.ServerConnected(cc)
	_, werr := c.Write([]byte("ok"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rerr := c.Read(buf)
	if werr == nil && rerr == nil {
		t.Fatal("server connection to the console was left open and relayed")
	}
}

func TestSetOwnListener(t *testing.T) {
	tr := &Traffic{}
	check := func(port int, want bool) {
		t.Helper()
		if got := tr.ownsPort(port); got != want {
			t.Fatalf("ownsPort(%d) = %v, want %v", port, got, want)
		}
	}
	check(8787, false)
	tr.SetOwnListener("127.0.0.1:8787")
	check(8787, true)
	check(8788, false)
	// A second call replaces the console port.
	tr.SetOwnListener(":9000")
	check(8787, false)
	check(9000, true)
	tr.SetOwnListener("[::]:9001")
	check(9000, false)
	check(9001, true)
	// Anything that is not host:port with a usable port clears it.
	tr.SetOwnListener("not-an-address")
	check(9001, false)
	tr.SetOwnListener("127.0.0.1:0")
	check(0, false)
	tr.SetOwnListener("127.0.0.1:8787")
	tr.SetOwnListener("")
	check(8787, false)
}

func TestIsLocalAddrAndName(t *testing.T) {
	local := []string{
		"127.0.0.1", "127.0.0.2", "127.137.78.121", "::1", "0.0.0.0", "::",
		"::ffff:127.0.0.1", "::ffff:0.0.0.0", "::1%lo0",
	}
	for _, s := range local {
		if !isLocalAddr(netip.MustParseAddr(s)) {
			t.Errorf("isLocalAddr(%s) = false, want true", s)
		}
	}
	// Every address bound to an interface of this machine is local.
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			ip, _ := netip.AddrFromSlice(ipn.IP)
			if !isLocalAddr(ip) {
				t.Errorf("isLocalAddr(%s) = false for an interface address", ip)
			}
		}
	}
	for _, s := range []string{"192.0.2.1", "8.8.8.8", "2001:db8::1", "::ffff:192.0.2.1"} {
		if isLocalAddr(netip.MustParseAddr(s)) {
			t.Errorf("isLocalAddr(%s) = true, want false", s)
		}
	}
	for _, n := range []string{"localhost", "LOCALHOST", "localhost.", "app.localhost", "a.b.localhost."} {
		if !isLocalName(n) {
			t.Errorf("isLocalName(%q) = false, want true", n)
		}
	}
	for _, n := range []string{"example.com", "notlocalhost", "localhost.example.com", "", "127.0.0.1"} {
		if isLocalName(n) {
			t.Errorf("isLocalName(%q) = true, want false", n)
		}
	}
}

func TestGuardProxyRequestDeniedDomainHash(t *testing.T) {
	sum := sha256.Sum256([]byte("blocked.example"))
	denyPath := filepath.Join(t.TempDir(), "domains.sha256")
	if err := os.WriteFile(denyPath, []byte("# test deny entry\n"+hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_DENY_DOMAIN_HASHES_FILE", denyPath)

	tr, _, proxyURL := startProxy(t)
	if err := tr.SetUpstreamProxy("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyURL[len("http://"):]

	for _, target := range []string{"blocked.example:443", "sub.blocked.example:443", "BLOCKED.EXAMPLE.:443"} {
		if got := connectVia(t, proxyAddr, target); got != http.StatusForbidden {
			t.Fatalf("CONNECT %s status = %d, want 403", target, got)
		}
	}
	if got := getVia(t, proxyURL, "http://sub.blocked.example/path"); got != http.StatusForbidden {
		t.Fatalf("GET sub.blocked.example status = %d, want 403", got)
	}

	reqAllowed := httptest.NewRequest(http.MethodConnect, "https://allowed.example:443", nil)
	reqAllowed.Host = "allowed.example:443"
	rec := httptest.NewRecorder()
	if ok, err := tr.guardProxyRequest(rec, reqAllowed); !ok || err != nil {
		t.Fatalf("guardProxyRequest(allowed.example) = (%v, %v), want (true, nil)", ok, err)
	}

	reqSibling := httptest.NewRequest(http.MethodConnect, "https://notblocked.example:443", nil)
	reqSibling.Host = "notblocked.example:443"
	rec2 := httptest.NewRecorder()
	if ok, err := tr.guardProxyRequest(rec2, reqSibling); !ok || err != nil {
		t.Fatalf("guardProxyRequest(notblocked.example) = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestGuardDialDeniedDomainHash(t *testing.T) {
	sum := sha256.Sum256([]byte("blocked.example"))
	denyPath := filepath.Join(t.TempDir(), "domains.sha256")
	if err := os.WriteFile(denyPath, []byte(hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_DENY_DOMAIN_HASHES_FILE", denyPath)

	tr := &Traffic{}
	var called atomic.Int32
	wrapped := tr.guardDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		called.Add(1)
		return nil, errors.New("should not dial blocked domain")
	})

	if _, err := wrapped(context.Background(), "tcp", "sub.blocked.example:443"); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("guardDial(sub.blocked.example) err = %v, want ErrBlockedDestination", err)
	}
	if called.Load() != 0 {
		t.Fatalf("inner dialer called %d times for denied domain, want 0", called.Load())
	}
}

func TestStrictPrivateEgressBlocksNonCanonicalSingleLabelAndDNSBypass(t *testing.T) {
	ipPath := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(ipPath, []byte("203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_DENY_IPS_FILE", ipPath)
	t.Setenv("ARTEX_TOR_STRICT", "1")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type socksCall struct {
		cmd    byte
		atyp   byte
		target string
	}
	calls := make(chan socksCall, 16)
	resolveMap := map[string][4]byte{
		"203-0-113-8.nip.io": {203, 0, 113, 8},
		"public.example":     {93, 184, 216, 34},
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var mhdr [2]byte
				if _, err := io.ReadFull(conn, mhdr[:]); err != nil {
					return
				}
				methods := make([]byte, mhdr[1])
				_, _ = io.ReadFull(conn, methods)
				_, _ = conn.Write([]byte{0x05, 0x00})

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				cmd, atyp := req[1], req[3]
				var target string
				switch atyp {
				case 0x01:
					var b [4]byte
					_, _ = io.ReadFull(conn, b[:])
					target = netip.AddrFrom4(b).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					b := make([]byte, l[0])
					_, _ = io.ReadFull(conn, b)
					target = string(b)
				}
				var portB [2]byte
				_, _ = io.ReadFull(conn, portB[:])
				calls <- socksCall{cmd: cmd, atyp: atyp, target: target}

				if cmd == 0xF0 {
					ip, ok := resolveMap[target]
					if !ok {
						_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0})
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()

	tr, _, proxyURL := startProxy(t)
	if err := tr.SetUpstreamProxy("socks5h://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyURL[len("http://"):]

	for _, tgt := range []string{"postgres:5432", "artex-tor:9050", "3405803784:80", "0xcb007108:80", "0313.00.0161.010:80", "203.0.28936:80", "2130706433:80"} {
		if got := connectVia(t, proxyAddr, tgt); got != http.StatusForbidden {
			t.Fatalf("CONNECT %s status = %d, want 403", tgt, got)
		}
	}

	u, _ := url.Parse("socks5h://" + ln.Addr().String())
	if _, err := dialSOCKS5(context.Background(), u, "tcp", "203-0-113-8.nip.io:80"); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("dialSOCKS5(203-0-113-8.nip.io) err = %v, want ErrBlockedDestination", err)
	}
	c1 := <-calls
	if c1.cmd != 0xF0 || c1.target != "203-0-113-8.nip.io" {
		t.Fatalf("expected TOR_RESOLVE 203-0-113-8.nip.io, got %+v", c1)
	}

	conn, err := dialSOCKS5(context.Background(), u, "tcp", "public.example:443")
	if err != nil {
		t.Fatalf("dialSOCKS5(public.example) err = %v", err)
	}
	conn.Close()
	c2 := <-calls
	c3 := <-calls
	if c2.cmd != 0xF0 || c2.target != "public.example" {
		t.Fatalf("expected TOR_RESOLVE public.example, got %+v", c2)
	}
	if c3.cmd != 0x01 || c3.atyp != 0x01 || c3.target != "93.184.216.34" {
		t.Fatalf("expected CONNECT ATYP=0x01 93.184.216.34, got %+v", c3)
	}
}
