package traffic

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

const (
	bridgeReadTimeout = 30 * time.Second
	bridgeDialTimeout = 30 * time.Second
)

// bridgeIdleTimeout bounds how long an HTTP-to-SOCKS5 CONNECT tunnel may remain
// completely silent in both directions before being closed. It is a var so tests
// can exercise idle expiry deterministically without waiting minutes.
var bridgeIdleTimeout = 10 * time.Minute

// upstreamProxyForMitm returns the proxy URL go-mitmproxy should dial.
//
// go-mitmproxy's internal GetProxyConn has two flaws for SOCKS5 upstreams:
//  1. It only recognizes scheme "socks5", sending HTTP CONNECT to "socks5h://".
//  2. When SOCKS5 dial fails (e.g. dead tor:9050), it calls conn.Close() on a
//     nil net.Conn, panicking instead of returning an error / 502 Bad Gateway.
//
// For socks5:// and socks5h://, Traffic therefore routes go-mitmproxy through
// an in-process loopback HTTP-to-SOCKS5 bridge that dials the configured SOCKS5
// upstream safely (passing domain names via ATYP 0x03 without local DNS) and
// returns HTTP 502 cleanly on any failure without falling back to direct dial.
func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func strictPrivateEgress() bool {
	return envBool("ARTEX_TOR_STRICT")
}

func (t *Traffic) upstreamProxyForMitm(_ *http.Request) (*url.URL, error) {
	u := t.upstream.Load()
	if u == nil {
		if strictPrivateEgress() {
			return nil, errors.New("traffic: upstream proxy required in private mode")
		}
		return nil, nil
	}
	switch u.Scheme {
	case "socks5", "socks5h":
		return t.ensureUpstreamBridge()
	default:
		return u, nil
	}
}

func (t *Traffic) ensureUpstreamBridge() (*url.URL, error) {
	t.bridgeMu.Lock()
	defer t.bridgeMu.Unlock()

	if t.stopping() {
		return nil, errors.New("traffic proxy is closing")
	}
	if t.bridge != nil {
		return t.bridge.url, nil
	}

	b, err := newUpstreamBridge(t)
	if err != nil {
		return nil, err
	}
	t.bridge = b
	return b.url, nil
}

type upstreamBridge struct {
	t          *Traffic
	ln         net.Listener
	url        *url.URL
	authHeader string

	stop chan struct{}
	once sync.Once
	wg   sync.WaitGroup

	mu     sync.Mutex
	active map[io.Closer]struct{}
}

func newUpstreamBridge(t *Traffic) (*upstreamBridge, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	addr := ln.Addr().String()
	t.own.add(portOfAddr(addr))

	user := "artex-bridge"
	u := &url.URL{
		Scheme: "http",
		Host:   addr,
		User:   url.UserPassword(user, token),
	}
	b := &upstreamBridge{
		t:          t,
		ln:         ln,
		url:        u,
		authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token)),
		stop:       make(chan struct{}),
		active:     map[io.Closer]struct{}{},
	}
	b.wg.Add(1)
	go b.serve()
	return b, nil
}

func (b *upstreamBridge) Close() error {
	var closeErr error
	b.once.Do(func() {
		close(b.stop)
		closeErr = b.ln.Close()
		if b.t != nil {
			b.t.own.remove(portOfAddr(b.ln.Addr().String()))
		}
		b.mu.Lock()
		for c := range b.active {
			_ = c.Close()
		}
		b.mu.Unlock()
	})
	b.wg.Wait()
	return closeErr
}

func (b *upstreamBridge) stopping() bool {
	select {
	case <-b.stop:
		return true
	default:
		return false
	}
}

func (b *upstreamBridge) trackConn(c io.Closer) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopping() {
		return false
	}
	b.active[c] = struct{}{}
	return true
}

func (b *upstreamBridge) untrackConn(c io.Closer) {
	b.mu.Lock()
	delete(b.active, c)
	b.mu.Unlock()
}

func (b *upstreamBridge) serve() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			if b.stopping() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			slog.Error("[traffic/bridge] accept error", "err", err)
			return
		}
		if !b.trackConn(conn) {
			_ = conn.Close()
			return
		}
		b.wg.Add(1)
		go func(c net.Conn) {
			defer b.wg.Done()
			defer b.untrackConn(c)
			defer c.Close()
			b.handleConn(c)
		}(conn)
	}
}

func (b *upstreamBridge) handleConn(client net.Conn) {
	if !isLoopbackRemote(client.RemoteAddr()) {
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(bridgeReadTimeout))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	gotAuth := req.Header.Get("Proxy-Authorization")
	if subtle.ConstantTimeCompare([]byte(gotAuth), []byte(b.authHeader)) != 1 {
		_ = req.Body.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"bridge\"\r\nConnection: close\r\n\r\n")
		return
	}

	u := b.t.upstream.Load()
	if u == nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") {
		_ = req.Body.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}

	if req.Method == http.MethodConnect {
		b.handleConnect(client, br, req, u)
		return
	}
	b.handleHTTP(client, req, u)
}

func (b *upstreamBridge) handleConnect(client net.Conn, br *bufio.Reader, req *http.Request, upstreamURL *url.URL) {
	_ = req.Body.Close()

	target := strings.TrimSpace(req.Host)
	if target == "" && req.URL != nil {
		target = strings.TrimSpace(req.URL.Host)
	}
	if target == "" {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
	}

	dialCtx, cancel := b.dialContext()
	upConn, err := dialSOCKS5(dialCtx, upstreamURL, "tcp", target)
	cancel()
	if err != nil {
		if errors.Is(err, ErrBlockedDestination) {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	if !b.trackConn(upConn) {
		_ = upConn.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer b.untrackConn(upConn)
	defer upConn.Close()

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	src := &bufferedConn{Conn: client, r: br}
	relayBidirectional(upConn, src, bridgeIdleTimeout)
}

// relayBidirectional copies bytes concurrently in both directions between a and b
// and only expires a connection when neither direction has transferred data for
// at least idle. Sharing activity across both halves prevents one-way streams
// (such as long-running SSE responses with a silent client) from timing out.
func relayBidirectional(a, b net.Conn, idle time.Duration) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	step := 5 * time.Second
	if idle > 0 {
		if quarter := idle / 4; quarter < step {
			step = quarter
		}
		if step < 10*time.Millisecond {
			step = min(idle, 10*time.Millisecond)
		}
	}

	relayOne := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			if idle > 0 {
				_ = src.SetReadDeadline(time.Now().Add(step))
			}
			n, rerr := src.Read(buf)
			if n > 0 {
				lastActivity.Store(time.Now().UnixNano())
				if idle > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(idle))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				var ne net.Error
				if idle > 0 && errors.As(rerr, &ne) && ne.Timeout() {
					if time.Since(time.Unix(0, lastActivity.Load())) < idle {
						continue
					}
				}
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relayOne(a, b)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		relayOne(b, a)
		closeWrite(b)
	}()
	wg.Wait()
}

func (b *upstreamBridge) handleHTTP(client net.Conn, req *http.Request, upstreamURL *url.URL) {
	defer req.Body.Close()

	outReq := req.Clone(context.Background())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = outReq.Host
	}
	for _, h := range []string{
		"Connection", "Proxy-Connection", "Proxy-Authorization",
		"Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		outReq.Header.Del(h)
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5(ctx, upstreamURL, network, addr)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: bridgeDialTimeout,
	}
	defer tr.CloseIdleConnections()

	dialCtx, cancel := b.dialContext()
	defer cancel()
	resp, err := tr.RoundTrip(outReq.WithContext(dialCtx))
	if err != nil {
		if errors.Is(err, ErrBlockedDestination) {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	_ = resp.Write(client)
}

func (b *upstreamBridge) dialContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), bridgeDialTimeout)
	go func() {
		select {
		case <-b.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

func resolveAndVerifyPolicyDest(ctx context.Context, upstreamURL *url.URL, host string) (string, error) {
	if upstreamURL == nil || (upstreamURL.Scheme != "socks5" && upstreamURL.Scheme != "socks5h") {
		return host, nil
	}
	if !strictPrivateEgress() {
		return host, nil
	}
	cidrs := loadDenyCIDRs()
	if len(cidrs) == 0 {
		return host, nil
	}
	h := normalizePolicyHost(host)
	if h == "" {
		return "", fmt.Errorf("%w: empty destination host", ErrBlockedDestination)
	}
	if ip, ok := parseAnyPolicyIP(h); ok {
		if isBlockedPolicyIP(ip, cidrs) {
			return "", fmt.Errorf("%w: %s", ErrBlockedDestination, ip)
		}
		return ip.String(), nil
	}
	if !strings.Contains(h, ".") {
		return "", fmt.Errorf("%w: single-label domain %q", ErrBlockedDestination, h)
	}
	if strings.HasSuffix(h, ".onion") {
		return h, nil
	}
	ip, err := torResolveSOCKS5URL(ctx, upstreamURL, h)
	if err != nil {
		return "", err
	}
	if isBlockedPolicyIP(ip, cidrs) {
		return "", fmt.Errorf("%w: resolved ip %s for %q", ErrBlockedDestination, ip, h)
	}
	return ip.String(), nil
}

func torResolveSOCKS5URL(ctx context.Context, proxyURL *url.URL, host string) (netip.Addr, error) {
	if proxyURL == nil {
		return netip.Addr{}, errors.New("missing upstream socks5 proxy URL")
	}
	if len(host) == 0 || len(host) > 255 {
		return netip.Addr{}, errors.New("invalid host length for tor resolve")
	}
	proxyHost := proxyURL.Hostname()
	proxyPort := proxyURL.Port()
	if proxyPort == "" {
		proxyPort = "1080"
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(proxyHost, proxyPort))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	var user, pass string
	var hasAuth bool
	if proxyURL.User != nil {
		pw, hasPass := proxyURL.User.Password()
		if proxyURL.User.Username() != "" || hasPass {
			user = proxyURL.User.Username()
			pass = pw
			hasAuth = true
		}
	}
	if hasAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x02, 0x00}); err != nil {
			return netip.Addr{}, err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return netip.Addr{}, err
		}
	}
	var mresp [2]byte
	if _, err := io.ReadFull(conn, mresp[:]); err != nil {
		return netip.Addr{}, err
	}
	if mresp[0] != 0x05 {
		return netip.Addr{}, fmt.Errorf("socks5 bad version: %d", mresp[0])
	}
	switch mresp[1] {
	case 0x00:
	case 0x02:
		if !hasAuth || len(user) > 255 || len(pass) > 255 {
			return netip.Addr{}, errors.New("socks5 invalid auth")
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 0x01, byte(len(user)))
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return netip.Addr{}, err
		}
		var aresp [2]byte
		if _, err := io.ReadFull(conn, aresp[:]); err != nil {
			return netip.Addr{}, err
		}
		if aresp[1] != 0x00 {
			return netip.Addr{}, fmt.Errorf("socks5 auth failed: %d", aresp[1])
		}
	default:
		return netip.Addr{}, fmt.Errorf("socks5 unsupported auth method: %d", mresp[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0xF0, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, 0x00, 0x00)
	if _, err := conn.Write(req); err != nil {
		return netip.Addr{}, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return netip.Addr{}, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return netip.Addr{}, fmt.Errorf("socks5 resolve failed: rep=0x%02x", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		var buf [6]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom4([4]byte(buf[:4])), nil
	case 0x04:
		var buf [18]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom16([16]byte(buf[:16])).Unmap(), nil
	default:
		return netip.Addr{}, fmt.Errorf("socks5 resolve unexpected atyp: 0x%02x", hdr[3])
	}
}

// dialSOCKS5 dials targetAddr through proxyURL (socks5:// or socks5h://).
// golang.org/x/net/proxy.SOCKS5 sends domain names via ATYP 0x03 without local
// DNS resolution for both schemes. When strict private IP policy is active,
// domain names (except .onion) are first resolved inside Tor via CMD=0xF0 and
// verified against the blocked IP policy before connecting via canonical IP.
func dialSOCKS5(ctx context.Context, proxyURL *url.URL, network, targetAddr string) (net.Conn, error) {
	if proxyURL == nil {
		return nil, errors.New("missing upstream socks5 proxy URL")
	}
	if thost, tport, err := net.SplitHostPort(targetAddr); err == nil {
		if resolvedHost, rerr := resolveAndVerifyPolicyDest(ctx, proxyURL, thost); rerr != nil {
			return nil, rerr
		} else if resolvedHost != "" {
			targetAddr = net.JoinHostPort(resolvedHost, tport)
		}
	}
	host := proxyURL.Hostname()
	port := proxyURL.Port()
	if port == "" {
		port = "1080"
	}
	proxyAddr := net.JoinHostPort(host, port)

	var auth *proxy.Auth
	if proxyURL.User != nil {
		pw, hasPass := proxyURL.User.Password()
		if proxyURL.User.Username() != "" || hasPass {
			auth = &proxy.Auth{
				User:     proxyURL.User.Username(),
				Password: pw,
			}
		}
	}

	base := &net.Dialer{Timeout: 15 * time.Second}
	dialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, base)
	if err != nil {
		return nil, err
	}
	cd, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("socks5 dialer does not support DialContext")
	}
	return cd.DialContext(ctx, network, targetAddr)
}
