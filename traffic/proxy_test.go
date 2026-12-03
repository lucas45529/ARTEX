package traffic

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateProxyURL(t *testing.T) {
	ok := []string{
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://10.0.0.1:1080",
		"socks5://user:pass@10.0.0.1:1080",
		"socks5h://artex:anonym@tor:9050",
		"socks5h://127.0.0.1:9050",
	}
	for _, raw := range ok {
		if _, err := ValidateProxyURL(raw); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", raw, err)
		}
	}
	bad := []string{
		"127.0.0.1:8080",         // no scheme
		"ftp://host:21",          // unsupported scheme
		"http://",                // no host
		"socks4://10.0.0.1:1080", // unsupported scheme
	}
	for _, raw := range bad {
		if _, err := ValidateProxyURL(raw); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", raw)
		}
	}
}

func TestSetUpstreamProxyStoreClear(t *testing.T) {
	tr := &Traffic{}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("initial upstream = %v, want nil", got)
	}
	if err := tr.SetUpstreamProxy("socks5://user:pass@10.0.0.1:1080"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5" || u.Host != "10.0.0.1:1080" {
		t.Fatalf("stored upstream = %v, want socks5://10.0.0.1:1080", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "user" || pw != "pass" {
		t.Fatalf("stored upstream lost credentials: %v", u)
	}
	// Empty clears back to direct.
	if err := tr.SetUpstreamProxy("  "); err != nil {
		t.Fatalf("SetUpstreamProxy(clear): %v", err)
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("after clear upstream = %v, want nil", got)
	}
	// Invalid value is rejected and does not mutate current state.
	if err := tr.SetUpstreamProxy("nope://x"); err == nil {
		t.Fatal("SetUpstreamProxy(invalid) expected error")
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("invalid set mutated upstream to %v, want nil", got)
	}
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Bare :port means "bind all interfaces" — the legacy default. The URL
		// agents consume must still point at loopback so they reach the local proxy.
		{":8788", "http://127.0.0.1:8788"},
		// Explicit loopback — the current default since #129 (open proxy exposure).
		{"127.0.0.1:8788", "http://127.0.0.1:8788"},
		// Explicit all-interface bind is still supported (remote capture via SSH).
		{"0.0.0.0:8788", "http://0.0.0.0:8788"},
	}
	for _, c := range cases {
		got := (&Traffic{addr: c.addr}).ProxyAddr()
		if got != c.want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

func TestSetUpstreamProxySOCKS5H(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy("socks5h://artex:anonym@tor:9050"); err != nil {
		t.Fatalf("SetUpstreamProxy(socks5h): %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5h" || u.Host != "tor:9050" {
		t.Fatalf("stored upstream = %v, want socks5h://artex:anonym@tor:9050", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "artex" || pw != "anonym" {
		t.Fatalf("stored upstream credentials = %v, want artex:anonym", u.User)
	}
}

type recordedSOCKS5Req struct {
	atyp byte
	host string
	port int
	user string
	pass string
}

// startMockUpstreamSOCKS5 runs an RFC 1928/1929 SOCKS5 server that records each
// CONNECT target's ATYP/host/port, requires user/pass if expectedUser != "",
// and forwards any connection for targetHost to targetAddr.
func startMockUpstreamSOCKS5(t *testing.T, expectedUser, expectedPass, targetHost, targetAddr string) (string, *[]recordedSOCKS5Req, *sync.Mutex) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var reqs []recordedSOCKS5Req

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))

				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != socks5Version {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}

				var rec recordedSOCKS5Req
				if expectedUser != "" {
					var hasUserPass bool
					for _, m := range methods {
						if m == socks5AuthUserPass {
							hasUserPass = true
						}
					}
					if !hasUserPass {
						_, _ = c.Write([]byte{socks5Version, socks5AuthNoAccept})
						return
					}
					_, _ = c.Write([]byte{socks5Version, socks5AuthUserPass})
					var ah [2]byte
					if _, err := io.ReadFull(c, ah[:]); err != nil || ah[0] != socks5UserPassVer {
						return
					}
					ubuf := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(c, ubuf); err != nil {
						return
					}
					var plen [1]byte
					if _, err := io.ReadFull(c, plen[:]); err != nil {
						return
					}
					pbuf := make([]byte, int(plen[0]))
					if _, err := io.ReadFull(c, pbuf); err != nil {
						return
					}
					rec.user = string(ubuf)
					rec.pass = string(pbuf)
					if rec.user != expectedUser || rec.pass != expectedPass {
						_, _ = c.Write([]byte{socks5UserPassVer, 0x01})
						return
					}
					_, _ = c.Write([]byte{socks5UserPassVer, 0x00})
				} else {
					_, _ = c.Write([]byte{socks5Version, socks5AuthNone})
				}

				var rh [4]byte
				if _, err := io.ReadFull(c, rh[:]); err != nil || rh[0] != socks5Version || rh[1] != socks5CmdConnect {
					return
				}
				rec.atyp = rh[3]
				switch rec.atyp {
				case socks5AtypIPv4:
					var ip [4]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					rec.host = net.IP(ip[:]).String()
				case socks5AtypDomain:
					var l [1]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					dom := make([]byte, int(l[0]))
					if _, err := io.ReadFull(c, dom); err != nil {
						return
					}
					rec.host = string(dom)
				case socks5AtypIPv6:
					var ip [16]byte
					if _, err := io.ReadFull(c, ip[:]); err != nil {
						return
					}
					rec.host = net.IP(ip[:]).String()
				default:
					return
				}
				var pbuf [2]byte
				if _, err := io.ReadFull(c, pbuf[:]); err != nil {
					return
				}
				rec.port = int(binary.BigEndian.Uint16(pbuf[:]))

				mu.Lock()
				reqs = append(reqs, rec)
				mu.Unlock()

				dialTarget := net.JoinHostPort(rec.host, strconv.Itoa(rec.port))
				if rec.host == targetHost {
					dialTarget = targetAddr
				}
				up, err := net.DialTimeout("tcp", dialTarget, 3*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{socks5Version, socks5RepConnectionRefused, 0, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_ = c.SetDeadline(time.Time{})
				_, _ = c.Write([]byte{socks5Version, socks5RepSuccess, 0, socks5AtypIPv4, 127, 0, 0, 1, 0, 0})

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, c)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(c, up)
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()
	return ln.Addr().String(), &reqs, &mu
}

func TestUpstreamSOCKS5RemoteDNS(t *testing.T) {
	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			var targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				_, _ = io.WriteString(w, "ok-via-"+scheme)
			}))
			t.Cleanup(target.Close)
			targetAddr := target.Listener.Addr().String()
			_, targetPortStr, _ := net.SplitHostPort(targetAddr)
			targetPort, _ := strconv.Atoi(targetPortStr)

			const remoteHost = "remote-only.example.invalid"
			socksAddr, reqs, mu := startMockUpstreamSOCKS5(t, "artex", "anonym", remoteHost, targetAddr)

			lookups := stubLookup(t, func(host string) []netip.Addr {
				return nil
			})

			tr, _, proxyURL := startProxy(t)
			if err := tr.SetUpstreamProxy(scheme + "://artex:anonym@" + socksAddr); err != nil {
				t.Fatalf("SetUpstreamProxy: %v", err)
			}

			pu, _ := url.Parse(proxyURL)
			client := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
			}
			resp, err := client.Get("http://" + net.JoinHostPort(remoteHost, targetPortStr) + "/probe")
			if err != nil {
				t.Fatalf("GET via %s upstream: %v", scheme, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != "ok-via-"+scheme {
				t.Fatalf("GET status=%d body=%q, want 200 ok-via-%s", resp.StatusCode, string(body), scheme)
			}
			if targetHits.Load() != 1 {
				t.Fatalf("target hits = %d, want 1", targetHits.Load())
			}
			if lookups.Load() != 0 {
				t.Fatalf("local guardLookup called %d times, want 0", lookups.Load())
			}

			mu.Lock()
			gotReqs := append([]recordedSOCKS5Req(nil), (*reqs)...)
			mu.Unlock()
			if len(gotReqs) != 1 {
				t.Fatalf("mock SOCKS5 received %d requests, want 1", len(gotReqs))
			}
			r := gotReqs[0]
			if r.atyp != socks5AtypDomain {
				t.Errorf("SOCKS5 ATYP = 0x%02x, want 0x%02x (domain / remote DNS)", r.atyp, socks5AtypDomain)
			}
			if r.host != remoteHost || r.port != targetPort {
				t.Errorf("SOCKS5 dest = %s:%d, want %s:%d", r.host, r.port, remoteHost, targetPort)
			}
			if r.user != "artex" || r.pass != "anonym" {
				t.Errorf("SOCKS5 auth = %q:%q, want artex:anonym", r.user, r.pass)
			}

			// Also verify HTTPS CONNECT through the same SOCKS5/SOCKS5H upstream.
			tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				_, _ = io.WriteString(w, "https-ok-via-"+scheme)
			}))
			t.Cleanup(tlsTarget.Close)
			tlsAddr := tlsTarget.Listener.Addr().String()
			_, tlsPortStr, _ := net.SplitHostPort(tlsAddr)
			tlsPort, _ := strconv.Atoi(tlsPortStr)

			const httpsHost = "tls-remote.example.invalid"
			tlsSocksAddr, tlsReqs, tlsMu := startMockUpstreamSOCKS5(t, "artex", "anonym", httpsHost, tlsAddr)
			if err := tr.SetUpstreamProxy(scheme + "://artex:anonym@" + tlsSocksAddr); err != nil {
				t.Fatalf("SetUpstreamProxy(tls): %v", err)
			}
			tlsClient := proxyClient(t, tr, proxyURL)
			tlsClient.Timeout = 5 * time.Second
			tresp, err := tlsClient.Get("https://" + net.JoinHostPort(httpsHost, tlsPortStr) + "/tls")
			if err != nil {
				t.Fatalf("HTTPS GET via %s upstream: %v", scheme, err)
			}
			tbody, _ := io.ReadAll(tresp.Body)
			_ = tresp.Body.Close()
			if tresp.StatusCode != http.StatusOK || string(tbody) != "https-ok-via-"+scheme {
				t.Fatalf("HTTPS GET status=%d body=%q, want 200 https-ok-via-%s", tresp.StatusCode, string(tbody), scheme)
			}
			if lookups.Load() != 0 {
				t.Fatalf("local guardLookup called %d times after HTTPS, want 0", lookups.Load())
			}
			tlsMu.Lock()
			gotTLSReqs := append([]recordedSOCKS5Req(nil), (*tlsReqs)...)
			tlsMu.Unlock()
			if len(gotTLSReqs) != 1 || gotTLSReqs[0].atyp != socks5AtypDomain || gotTLSReqs[0].host != httpsHost || gotTLSReqs[0].port != tlsPort {
				t.Fatalf("HTTPS SOCKS5 reqs = %+v, want 1 domain req to %s:%d", gotTLSReqs, httpsHost, tlsPort)
			}
		})
	}
}

func TestDeadUpstreamProxyClean502NoPanicNoDirectFallback(t *testing.T) {
	var directHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_, _ = io.WriteString(w, "direct-leak")
	}))
	t.Cleanup(target.Close)
	targetAddr := target.Listener.Addr().String()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	upstreams := []struct {
		name string
		url  string
	}{
		{"http", "http://" + deadAddr},
		{"socks5", "socks5://" + deadAddr},
		{"socks5h", "socks5h://artex:anonym@" + deadAddr},
	}

	for _, tc := range upstreams {
		t.Run(tc.name, func(t *testing.T) {
			tr, _, proxyURL := startProxy(t)
			if err := tr.SetUpstreamProxy(tc.url); err != nil {
				t.Fatalf("SetUpstreamProxy(%q): %v", tc.url, err)
			}
			proxyAddr := strings.TrimPrefix(proxyURL, "http://")

			// 1. Plain HTTP GET must return 502 cleanly (no panic, no EOF, no direct fallback).
			pu, _ := url.Parse(proxyURL)
			client := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
			}
			resp, err := client.Get("http://" + targetAddr + "/plain")
			if err != nil {
				t.Fatalf("plain GET via dead %s upstream failed with transport error (expected clean 502): %v", tc.name, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("plain GET status = %d, want 502 Bad Gateway", resp.StatusCode)
			}

			// 2. HTTPS CONNECT must return 502 cleanly (no nil-conn panic, no EOF, no direct fallback).
			c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
			if err != nil {
				_ = c.Close()
				t.Fatalf("write CONNECT: %v", err)
			}
			cresp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			_ = c.Close()
			if err != nil {
				t.Fatalf("CONNECT via dead %s upstream failed (expected clean 502): %v", tc.name, err)
			}
			if cresp.StatusCode != http.StatusBadGateway {
				t.Fatalf("CONNECT status = %d, want 502 Bad Gateway", cresp.StatusCode)
			}
		})
	}

	if got := directHits.Load(); got != 0 {
		t.Fatalf("target received %d direct connection(s), want 0", got)
	}
}

func TestPrivateModeEmptyUpstreamFailsClosedZeroLocalDNS(t *testing.T) {
	var directHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_, _ = io.WriteString(w, "direct-leak")
	}))
	t.Cleanup(target.Close)
	targetAddr := target.Listener.Addr().String()

	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "1")

	lookups := stubLookup(t, func(host string) []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	})
	tr, _, proxyURL := startProxy(t)
	pu, _ := url.Parse(proxyURL)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
	}

	// 1. Plain HTTP to IP literal must fail closed (502/403), zero direct hits in ARTEX_TOR_STRICT=1.
	resp, err := client.Get("http://" + targetAddr + "/leak")
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("plain HTTP with empty upstream succeeded in strict Tor mode")
		}
	}
	// 2. Domain GET must fail closed with ZERO local DNS lookups.
	resp2, err := client.Get("http://secret-leak-check.example.invalid/leak")
	if err == nil {
		_ = resp2.Body.Close()
		if resp2.StatusCode == http.StatusOK {
			t.Fatal("domain GET with empty upstream succeeded in strict Tor mode")
		}
	}
	// 3. CONNECT must fail closed with ZERO local DNS lookups.
	proxyAddr := strings.TrimPrefix(proxyURL, "http://")
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = fmt.Fprintf(c, "CONNECT secret-connect.example.invalid:443 HTTP/1.1\r\nHost: secret-connect.example.invalid:443\r\n\r\n")
	cresp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	_ = c.Close()
	if err == nil && cresp.StatusCode == http.StatusOK {
		t.Fatal("CONNECT with empty upstream succeeded in strict Tor mode")
	}
	// 4. Direct upstreamProxyForMitm check.
	if u, err := tr.upstreamProxyForMitm(nil); err == nil || u != nil {
		t.Fatalf("upstreamProxyForMitm = (%v, %v), want (nil, error)", u, err)
	}
	if lookups.Load() != 0 {
		t.Fatalf("local guardLookup called %d times with empty upstream in ARTEX_TOR_STRICT=1, want 0", lookups.Load())
	}
	if got := directHits.Load(); got != 0 {
		t.Fatalf("target received %d direct connection(s), want 0", got)
	}

	// 5. Non-Tor Private Mode (ARTEX_PRIVATE_MODE=1, ARTEX_TOR_STRICT=0) permits Mullvad-routed direct HTTP.
	t.Setenv("ARTEX_TOR_STRICT", "")
	if u, err := tr.upstreamProxyForMitm(nil); err != nil || u != nil {
		t.Fatalf("non-Tor private mode upstreamProxyForMitm = (%v, %v), want (nil, nil)", u, err)
	}
	respDirect, err := client.Get("http://" + targetAddr + "/mullvad-ok")
	if err != nil {
		t.Fatalf("non-Tor private mode GET failed: %v", err)
	}
	_ = respDirect.Body.Close()
	if respDirect.StatusCode != http.StatusOK || directHits.Load() != 1 {
		t.Fatalf("non-Tor private mode GET status=%d hits=%d, want 200 and 1", respDirect.StatusCode, directHits.Load())
	}
}
