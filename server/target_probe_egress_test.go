package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// The first contact with a target, the fingerprint probe, leaves the way the
// agents' traffic does: through the proxy in effect, with the name of the
// target resolved by that proxy, and never around it. None of these tests needs
// a database: they drive the client of the probe (newTargetProbe) the way
// FingerprintTarget does.

// The name of a stub target. The .invalid TLD never resolves (RFC 6761), so a
// probe that looked the name up itself could not reach anything.
const probeTargetHost = "target.invalid"

// stubTarget answers like the web server behind a stub proxy. It also records
// the requests that reach it.
type stubTarget struct {
	mu       sync.Mutex
	requests []string // "METHOD host path"
}

func (st *stubTarget) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		st.mu.Lock()
		st.requests = append(st.requests, req.Method+" "+req.Host+" "+req.URL.Path)
		st.mu.Unlock()
		resp := &http.Response{StatusCode: 200, Header: http.Header{}, ProtoMajor: 1, ProtoMinor: 1, Request: req}
		switch req.URL.Path {
		case "/to-same-scope":
			resp.StatusCode = 302
			resp.Header.Set("Location", "http://"+req.Host+"/final")
		case "/to-other-host":
			resp.StatusCode = 302
			resp.Header.Set("Location", "http://other.invalid/elsewhere")
		}
		body := "<title>stub</title>"
		resp.Header.Set("Server", "stub-target")
		resp.ContentLength = int64(len(body))
		resp.Body = io.NopCloser(strings.NewReader(body))
		if err := resp.Write(conn); err != nil {
			return
		}
	}
}

func (st *stubTarget) seen() []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]string(nil), st.requests...)
}

// stubSOCKS5 is a SOCKS5 proxy that records the destination of every CONNECT
// and then plays the target itself.
type stubSOCKS5 struct {
	ln     net.Listener
	target stubTarget
	mu     sync.Mutex
	dests  []socksDest
}

type socksDest struct {
	atyp byte
	host string // the name for atyp 3, the address otherwise
	port int
}

func newStubSOCKS5(t *testing.T) *stubSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &stubSOCKS5{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return s
}

func (s *stubSOCKS5) addr() string { return s.ln.Addr().String() }

func (s *stubSOCKS5) handle(c net.Conn) {
	br := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
		c.Close()
		return
	}
	if _, err := io.CopyN(io.Discard, br, int64(head[1])); err != nil {
		c.Close()
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
		c.Close()
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[1] != 1 {
		c.Close()
		return
	}
	d := socksDest{atyp: req[3]}
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		_, _ = io.ReadFull(br, b)
		d.host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		_, _ = io.ReadFull(br, b)
		d.host = net.IP(b).String()
	case 3:
		n, _ := br.ReadByte()
		b := make([]byte, n)
		_, _ = io.ReadFull(br, b)
		d.host = string(b)
	}
	pb := make([]byte, 2)
	_, _ = io.ReadFull(br, pb)
	d.port = int(binary.BigEndian.Uint16(pb))
	s.mu.Lock()
	s.dests = append(s.dests, d)
	s.mu.Unlock()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		c.Close()
		return
	}
	s.target.serve(&bufferedConn{Conn: c, r: br})
}

func (s *stubSOCKS5) destinations() []socksDest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]socksDest(nil), s.dests...)
}

// bufferedConn reads through the bufio.Reader that already holds client bytes.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// stubHTTPProxy is an HTTP proxy that records what the client asks of it.
type stubHTTPProxy struct {
	srv      *http.Server
	ln       net.Listener
	mu       sync.Mutex
	plain    []string // absolute request URLs, "GET http://host/path"
	connects []string // CONNECT authorities
}

func newStubHTTPProxy(t *testing.T) *stubHTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stubHTTPProxy{ln: ln}
	p.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		if r.Method == http.MethodConnect {
			p.connects = append(p.connects, r.Host)
		} else {
			p.plain = append(p.plain, r.Method+" "+r.URL.String())
		}
		p.mu.Unlock()
		if r.Method == http.MethodConnect {
			// The client wants a tunnel to speak TLS in; the stub has none to give.
			http.Error(w, "no tunnel", http.StatusBadGateway)
			return
		}
		w.Header().Set("Server", "stub-proxy")
		_, _ = io.WriteString(w, "<title>via proxy</title>")
	})}
	go p.srv.Serve(ln)
	t.Cleanup(func() { p.srv.Close() })
	return p
}

func (p *stubHTTPProxy) addr() string { return p.ln.Addr().String() }

func (p *stubHTTPProxy) seen() (plain, connects []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.plain...), append([]string(nil), p.connects...)
}

// stubLocalTarget is a plain local listener standing in for a target that
// must stay untouched; it counts connections.
type stubLocalTarget struct {
	ln    net.Listener
	mu    sync.Mutex
	conns int
}

func newStubLocalTarget(t *testing.T) *stubLocalTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &stubLocalTarget{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.mu.Lock()
			l.conns++
			l.mu.Unlock()
			go (&stubTarget{}).serve(c)
		}
	}()
	return l
}

func (l *stubLocalTarget) url() string { return "http://" + l.ln.Addr().String() + "/" }

func (l *stubLocalTarget) connections() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conns
}

// closedAddr is an address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

// probeServer is a Server whose manager has the given global proxy. The probe
// reads nothing else of it.
func probeServer(globalProxy string) *Server {
	return &Server{m: &Manager{globalProxy: globalProxy}}
}

// runProbe does what FingerprintTarget does for its first request: the client
// of newTargetProbe fetches the root URL.
func runProbe(t *testing.T, s *Server, rawURL string) (*targetProbe, *http.Response, error) {
	t.Helper()
	root, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	probe, err := s.newTargetProbe(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(probe.close)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := probe.client.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return probe, resp, err
}

// (a) A SOCKS5 proxy gets the host name, not an address: the name is resolved
// by the proxy and not by this process.
func TestTargetProbeSOCKS5ProxyReceivesHostName(t *testing.T) {
	stub := newStubSOCKS5(t)
	s := probeServer("socks5://" + stub.addr())

	_, resp, err := runProbe(t, s, "http://"+probeTargetHost+":8080/")
	if err != nil {
		t.Fatalf("probe through the SOCKS5 proxy: %v", err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Server") != "stub-target" {
		t.Fatalf("response did not come from the target behind the proxy: %d %q", resp.StatusCode, resp.Header.Get("Server"))
	}
	dests := stub.destinations()
	if len(dests) != 1 {
		t.Fatalf("SOCKS5 CONNECTs = %+v, want exactly one", dests)
	}
	if dests[0].atyp != 3 || dests[0].host != probeTargetHost || dests[0].port != 8080 {
		t.Fatalf("SOCKS5 destination = %+v, want the domain %s:8080 (ATYP 3)", dests[0], probeTargetHost)
	}
}

// (a) for an https target: the TLS handshake runs through the tunnel to a
// name, and the probe fails there rather than around the proxy.
func TestTargetProbeSOCKS5ProxyReceivesHostNameForHTTPS(t *testing.T) {
	stub := newStubSOCKS5(t)
	s := probeServer("socks5://" + stub.addr())

	_, _, err := runProbe(t, s, "https://"+probeTargetHost+"/")
	if err == nil {
		t.Fatal("the stub speaks no TLS: the probe must fail")
	}
	dests := stub.destinations()
	if len(dests) != 1 || dests[0].atyp != 3 || dests[0].host != probeTargetHost || dests[0].port != 443 {
		t.Fatalf("SOCKS5 destinations = %+v, want one domain %s:443", dests, probeTargetHost)
	}
}

// (b) An HTTP proxy gets the name in the request line, and in the CONNECT of
// an https target.
func TestTargetProbeHTTPProxyReceivesHostName(t *testing.T) {
	stub := newStubHTTPProxy(t)
	s := probeServer("http://" + stub.addr())

	_, resp, err := runProbe(t, s, "http://"+probeTargetHost+":8080/path")
	if err != nil {
		t.Fatalf("probe through the HTTP proxy: %v", err)
	}
	if resp.Header.Get("Server") != "stub-proxy" {
		t.Fatalf("response did not come from the proxy: %q", resp.Header.Get("Server"))
	}
	plain, connects := stub.seen()
	if len(plain) != 1 || plain[0] != "GET http://"+probeTargetHost+":8080/path" || len(connects) != 0 {
		t.Fatalf("proxy saw plain=%v connects=%v, want one GET with the name", plain, connects)
	}

	if _, _, err := runProbe(t, s, "https://"+probeTargetHost+"/"); err == nil {
		t.Fatal("the stub proxy refuses the tunnel: the probe must fail")
	}
	_, connects = stub.seen()
	if len(connects) != 1 || connects[0] != probeTargetHost+":443" {
		t.Fatalf("proxy CONNECTs = %v, want [%s:443]", connects, probeTargetHost)
	}
}

// (c) A proxy that cannot be used makes the probe fail. The stand-in for the
// target sees no connection: there is no fallback to a direct one.
func TestTargetProbeNeverFallsBackToDirect(t *testing.T) {
	dead := closedAddr(t)
	for _, tc := range []struct{ name, proxy string }{
		{"socks5 not listening", "socks5://" + dead},
		{"http not listening", "http://" + dead},
		{"scheme the transport cannot dial", "ftp://" + dead},
		{"address that cannot be parsed", "http://[::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newStubLocalTarget(t)
			_, _, err := runProbe(t, probeServer(tc.proxy), target.url())
			if err == nil {
				t.Fatal("probe succeeded although the proxy cannot be used")
			}
			// Let a stray direct attempt show up before counting.
			time.Sleep(200 * time.Millisecond)
			if n := target.connections(); n != 0 {
				t.Fatalf("target saw %d connections, want 0", n)
			}
		})
	}

	t.Run("socks5 refuses", func(t *testing.T) {
		refusing, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer refusing.Close()
		go func() {
			for {
				c, err := refusing.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 3)
				_, _ = io.ReadFull(c, buf)
				_, _ = c.Write([]byte{5, 0xff}) // no acceptable method
				c.Close()
			}
		}()
		target := newStubLocalTarget(t)
		if _, _, err := runProbe(t, probeServer("socks5://"+refusing.Addr().String()), target.url()); err == nil {
			t.Fatal("probe succeeded although the proxy refused it")
		}
		time.Sleep(200 * time.Millisecond)
		if n := target.connections(); n != 0 {
			t.Fatalf("target saw %d connections, want 0", n)
		}
	})
}

// (d) Without a proxy the probe reaches the target directly, as before.
func TestTargetProbeWithoutProxyIsDirect(t *testing.T) {
	target := newStubLocalTarget(t)
	_, resp, err := runProbe(t, probeServer(""), target.url())
	if err != nil {
		t.Fatalf("direct probe: %v", err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Server") != "stub-target" {
		t.Fatalf("direct response = %d %q", resp.StatusCode, resp.Header.Get("Server"))
	}
	if n := target.connections(); n != 1 {
		t.Fatalf("target saw %d connections, want 1", n)
	}
}

// (e) The redirect policy of the probe holds through a proxy: a hop inside the
// scope of the root is followed, one to another host is recorded and not
// followed, and no connection to the other host is opened.
func TestTargetProbeRedirectPolicyThroughProxy(t *testing.T) {
	stub := newStubSOCKS5(t)
	s := probeServer("socks5://" + stub.addr())
	base := "http://" + probeTargetHost + ":8080"

	probe, resp, err := runProbe(t, s, base+"/to-same-scope")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Request.URL.String() != base+"/final" {
		t.Fatalf("same-scope redirect: ended at %s with %d, want %s/final with 200", resp.Request.URL, resp.StatusCode, base)
	}
	if len(probe.redirects) != 1 || probe.redirects[0] != base+"/final" || probe.crossHostRedirect != "" {
		t.Fatalf("same-scope redirect recorded %v cross=%q", probe.redirects, probe.crossHostRedirect)
	}

	probe, resp, err = runProbe(t, s, base+"/to-other-host")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 302 || resp.Request.URL.String() != base+"/to-other-host" {
		t.Fatalf("cross-host redirect was followed: ended at %s with %d", resp.Request.URL, resp.StatusCode)
	}
	if probe.crossHostRedirect != "other.invalid" || len(probe.redirects) != 1 {
		t.Fatalf("cross-host redirect recorded %v cross=%q", probe.redirects, probe.crossHostRedirect)
	}
	for _, d := range stub.destinations() {
		if d.host != probeTargetHost {
			t.Fatalf("a connection was opened to %s through the proxy: %+v", d.host, stub.destinations())
		}
	}
	for _, r := range stub.target.seen() {
		if strings.Contains(r, "other.invalid") {
			t.Fatalf("the other host was requested: %v", stub.target.seen())
		}
	}
}

// While capture is on the probe takes the way the agents' first request takes:
// the recording proxy, whose CA it trusts, which itself leaves through the
// global proxy. With capture off it goes straight to the global proxy.
func TestTargetProbeFollowsTheProxyOfTheAgents(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{globalProxy: "socks5://127.0.0.1:9", traffic: tr, trafficOn: true}
	s := &Server{m: m}
	root, _ := url.Parse("https://" + probeTargetHost + "/")

	probe, err := s.newTargetProbe(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	pt, ok := probe.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", probe.client.Transport)
	}
	got, err := pt.Proxy(&http.Request{URL: root})
	if err != nil || got == nil || got.String() != tr.ProxyAddr() {
		t.Fatalf("capture on: proxy = %v (%v), want the recording proxy %s", got, err, tr.ProxyAddr())
	}
	if pt.TLSClientConfig == nil || pt.TLSClientConfig.RootCAs == nil {
		t.Fatal("capture on: the probe does not trust the recording proxy's CA")
	}

	m.trafficOn = false
	probe, err = s.newTargetProbe(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	pt = probe.client.Transport.(*http.Transport)
	got, err = pt.Proxy(&http.Request{URL: root})
	if err != nil || got == nil || got.String() != "socks5://127.0.0.1:9" {
		t.Fatalf("capture off: proxy = %v (%v), want the global proxy", got, err)
	}
	if pt.TLSClientConfig != nil && pt.TLSClientConfig.RootCAs != nil {
		t.Fatal("capture off: no custom CA is needed")
	}
}
