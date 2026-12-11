package agent

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestQuotaAwareHTTPClientProxyAndStrictTor(t *testing.T) {
	// socks5h:// must be accepted alongside http/https/socks5.
	c, err := quotaAwareHTTPClient("socks5h://artex:anonym@127.0.0.1:9050", "", "")
	if err != nil {
		t.Fatalf("socks5h proxy rejected: %v", err)
	}
	qt, ok := c.Transport.(quotaAwareTransport)
	if !ok {
		t.Fatalf("unexpected transport type %T", c.Transport)
	}
	tr, ok := qt.base.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatalf("expected *http.Transport with Proxy set, got %T", qt.base)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/messages", nil)
	pu, err := tr.Proxy(req)
	if err != nil || pu == nil || pu.Scheme != "socks5h" || pu.Host != "127.0.0.1:9050" {
		t.Fatalf("Proxy(req) = %v, %v; want socks5h://127.0.0.1:9050", pu, err)
	}

	// ARTEX_PRIVATE_MODE=1 without ARTEX_TOR_STRICT keeps empty proxy allowed (Mullvad VPN path).
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("ARTEX_PRIVATE_MODE", "1")
	t.Setenv("ARTEX_TOR_STRICT", "")
	cPriv, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatalf("empty proxy in private mode without tor-strict: %v", err)
	}
	resp, err := cPriv.Get(srv.URL)
	if err != nil {
		t.Fatalf("empty proxy request in private mode without tor-strict failed: %v", err)
	}
	_ = resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}

	// ARTEX_TOR_STRICT=1 with empty proxy refuses non-loopback direct dials while allowing loopback.
	t.Setenv("ARTEX_TOR_STRICT", "1")
	cTor, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient tor strict: %v", err)
	}
	resp2, err := cTor.Get(srv.URL) // 127.0.0.1 loopback still allowed
	if err != nil {
		t.Fatalf("loopback in tor strict failed: %v", err)
	}
	_ = resp2.Body.Close()

	resp3, err := cTor.Get("http://203.0.113.10:443/v1/messages")
	if err == nil {
		_ = resp3.Body.Close()
		t.Fatal("expected non-loopback direct dial to fail closed in ARTEX_TOR_STRICT=1")
	}
	if !strings.Contains(err.Error(), "strict Tor mode") {
		t.Fatalf("unexpected error for non-loopback dial in ARTEX_TOR_STRICT=1: %v", err)
	}
}

func TestQuotaAwareHTTPClientTimeoutsAndSocks5CircuitIsolation(t *testing.T) {
	c, err := quotaAwareHTTPClient("socks5h://artex-llm:pw1@127.0.0.1:9050", "", "")
	if err != nil {
		t.Fatalf("socks5h client failed: %v", err)
	}
	qt := c.Transport.(quotaAwareTransport)
	tr := qt.base.(*http.Transport)
	if tr.ResponseHeaderTimeout <= 0 || tr.TLSHandshakeTimeout <= 0 || tr.IdleConnTimeout <= 0 {
		t.Fatalf("expected positive timeouts, got header=%v tls=%v idle=%v", tr.ResponseHeaderTimeout, tr.TLSHandshakeTimeout, tr.IdleConnTimeout)
	}
	if !tr.DisableKeepAlives || tr.ForceAttemptHTTP2 {
		t.Fatalf("expected DisableKeepAlives=true and ForceAttemptHTTP2=false for socks5h, got DisableKeepAlives=%v ForceAttemptHTTP2=%v", tr.DisableKeepAlives, tr.ForceAttemptHTTP2)
	}

	req1 := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/chat/completions", nil)
	req2 := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/chat/completions", nil)
	pu1, err := tr.Proxy(req1)
	if err != nil {
		t.Fatal(err)
	}
	pu2, err := tr.Proxy(req2)
	if err != nil {
		t.Fatal(err)
	}
	if pu1.User == nil || pu2.User == nil {
		t.Fatalf("expected per-request SOCKS5 userinfo, got %v / %v", pu1.User, pu2.User)
	}
	u1, u2 := pu1.User.Username(), pu2.User.Username()
	if !strings.HasPrefix(u1, "artex-llm-") || !strings.HasPrefix(u2, "artex-llm-") || u1 == u2 {
		t.Fatalf("expected distinct randomized artex-llm-* SOCKS5 usernames, got %q and %q", u1, u2)
	}
	p1, ok1 := pu1.User.Password()
	p2, ok2 := pu2.User.Password()
	if !ok1 || !ok2 || p1 != "pw1" || p2 != "pw1" {
		t.Fatalf("expected preserved SOCKS5 password pw1, got %q/%v and %q/%v", p1, ok1, p2, ok2)
	}
}

type stubRoundTripper func(*http.Request) (*http.Response, error)

func (f stubRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestQuotaAwareTransportBlocksPrivateHostnamesInPrivateMode(t *testing.T) {
	var hits atomic.Int32
	tr := quotaAwareTransport{
		base: stubRoundTripper(func(_ *http.Request) (*http.Response, error) {
			hits.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}),
	}

	for _, envName := range []string{"ARTEX_PRIVATE_MODE", "ARTEX_TOR_STRICT"} {
		t.Run(envName, func(t *testing.T) {
			t.Setenv("ARTEX_PRIVATE_MODE", "")
			t.Setenv("ARTEX_TOR_STRICT", "")
			t.Setenv(envName, "1")
			hits.Store(0)

			for _, host := range []string{"node.example.ts.net", "box.local", "svc.internal", "gw.lan", "printer.home.arpa"} {
				req := httptest.NewRequest(http.MethodPost, "https://"+host+":8443/v1/chat/completions", nil)
				resp, err := tr.RoundTrip(req)
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "private/local hostname") {
					t.Fatalf("%s=%s host %q: err=%v, want private/local hostname refusal", envName, "1", host, err)
				}
			}
			if hits.Load() != 0 {
				t.Fatalf("private hosts must fail before base RoundTrip, got hits=%d", hits.Load())
			}

			okReq := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/chat/completions", nil)
			resp, err := tr.RoundTrip(okReq)
			if err != nil {
				t.Fatalf("public host api.example.com rejected unexpectedly: %v", err)
			}
			_ = resp.Body.Close()
			if hits.Load() != 1 {
				t.Fatalf("public host hits=%d, want 1", hits.Load())
			}
		})
	}
}

func TestQuotaAwareHTTPClientSocks5ForcesHTTP11ALPNOverH2Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "proto=%d", r.ProtoMajor)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu       sync.Mutex
		sawUsers []string
		wg       sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if slices.Contains(methods, 2) {
					_, _ = conn.Write([]byte{5, 2})
					var ah [2]byte
					if _, err := io.ReadFull(conn, ah[:]); err != nil {
						return
					}
					ubuf := make([]byte, ah[1])
					if _, err := io.ReadFull(conn, ubuf); err != nil {
						return
					}
					var plen [1]byte
					if _, err := io.ReadFull(conn, plen[:]); err != nil {
						return
					}
					pbuf := make([]byte, plen[0])
					if _, err := io.ReadFull(conn, pbuf); err != nil {
						return
					}
					mu.Lock()
					sawUsers = append(sawUsers, string(ubuf))
					mu.Unlock()
					_, _ = conn.Write([]byte{1, 0})
				} else {
					_, _ = conn.Write([]byte{5, 0})
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 5 || reqHdr[1] != 1 {
					return
				}
				switch reqHdr[3] {
				case 1:
					var skip [6]byte
					if _, err := io.ReadFull(conn, skip[:]); err != nil {
						return
					}
				case 3:
					var dlen [1]byte
					if _, err := io.ReadFull(conn, dlen[:]); err != nil {
						return
					}
					skip := make([]byte, int(dlen[0])+2)
					if _, err := io.ReadFull(conn, skip); err != nil {
						return
					}
				case 4:
					var skip [18]byte
					if _, err := io.ReadFull(conn, skip[:]); err != nil {
						return
					}
				default:
					return
				}
				target, err := net.Dial("tcp", srv.Listener.Addr().String())
				if err != nil {
					_, _ = conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer target.Close()
				_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				var pipeWG sync.WaitGroup
				pipeWG.Add(1)
				go func() {
					defer pipeWG.Done()
					_, _ = io.Copy(target, conn)
				}()
				_, _ = io.Copy(conn, target)
				pipeWG.Wait()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	c, err := quotaAwareHTTPClient("socks5h://artex-llm:pw@"+ln.Addr().String(), "", "")
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient failed: %v", err)
	}
	qt := c.Transport.(quotaAwareTransport)
	tr := qt.base.(*http.Transport)

	if tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() {
		t.Fatalf("expected HTTP/1.1-only Protocols on socks5h transport, got %+v", tr.Protocols)
	}
	if tr.TLSClientConfig == nil || !slices.Contains(tr.TLSClientConfig.NextProtos, "http/1.1") || slices.Contains(tr.TLSClientConfig.NextProtos, "h2") {
		t.Fatalf("expected TLSClientConfig.NextProtos=[http/1.1] without h2, got %+v", tr.TLSClientConfig)
	}

	tlsCfg := tr.TLSClientConfig.Clone()
	tlsCfg.InsecureSkipVerify = true
	tr.TLSClientConfig = tlsCfg

	// Replace URL host with a non-IP domain so socks5h sends atyp=3 cleanly while proxy routes to srv.
	reqURL := strings.Replace(srv.URL, "127.0.0.1", "api.example.com", 1) + "/v1/chat/completions"
	req, err := http.NewRequest(http.MethodPost, reqURL, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("real socks5h H2-capable server request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "proto=1" {
		t.Fatalf("got status=%d body=%q, want 200 proto=1", resp.StatusCode, string(body))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sawUsers) != 1 || !strings.HasPrefix(sawUsers[0], "artex-llm-") {
		t.Fatalf("expected rotated artex-llm-* SOCKS5 user, got %v", sawUsers)
	}
}
