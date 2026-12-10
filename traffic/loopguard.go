package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// The recording proxy, the SOCKS5 front end and the transparent front end take
// no credentials, so an agent that reaches one of them could name this server's
// own console as the destination and have the server open a connection to
// itself, from a source address the console trusts. The loop guard refuses any
// destination that is one of this server's own listeners.
//
// A destination counts as such when its port belongs to an own listener (the
// console, the recording proxy, the SOCKS5 and transparent listeners) and its
// address is local: loopback, unspecified, or bound to an interface of this
// machine. The comparison is by port on any local address, not by the exact
// bind address, because a listener on 127.0.0.1 and one on [::1] or on the
// machine's own address are the same server to the person who configured it.
// The name "localhost" and any name that resolves to a local address count too,
// checked after resolution at dial time. Other loopback ports stay reachable.

// ErrOwnListener is returned for a destination that is one of this server's
// own listeners.
var ErrOwnListener = errors.New("destination is one of this server's own listeners")

// ErrBlockedDestination is returned when a destination matches the egress
// policy deny list.
var ErrBlockedDestination = errors.New("destination blocked by egress policy")

type denyHashCacheState struct {
	mu      sync.Mutex
	path    string
	modTime int64
	size    int64
	hashes  map[string]struct{}
}

type denyCIDRCacheState struct {
	mu      sync.Mutex
	path    string
	modTime int64
	size    int64
	cidrs   []netip.Prefix
}

var (
	denyDomainHashes denyHashCacheState
	denyIPCIDRs      denyCIDRCacheState
)

func loadDenyCIDRs() []netip.Prefix {
	path := strings.TrimSpace(os.Getenv("ARTEX_DENY_IPS_FILE"))
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	mtime := info.ModTime().UnixNano()
	size := info.Size()

	denyIPCIDRs.mu.Lock()
	defer denyIPCIDRs.mu.Unlock()
	if denyIPCIDRs.path == path && denyIPCIDRs.modTime == mtime && denyIPCIDRs.size == size && denyIPCIDRs.cidrs != nil {
		return denyIPCIDRs.cidrs
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var parsed []netip.Prefix
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		tok := strings.TrimSpace(line)
		if tok == "" {
			continue
		}
		if p, err := netip.ParsePrefix(tok); err == nil {
			parsed = append(parsed, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(tok); err == nil {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			parsed = append(parsed, netip.PrefixFrom(a, bits))
		}
	}
	denyIPCIDRs.path = path
	denyIPCIDRs.modTime = mtime
	denyIPCIDRs.size = size
	denyIPCIDRs.cidrs = parsed
	return parsed
}

func normalizePolicyHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
}

func parseIPComponent(part string) (uint64, bool) {
	if part == "" || strings.ContainsRune(part, '_') {
		return 0, false
	}
	for i := 0; i < len(part); i++ {
		c := part[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == 'x' || c == 'X'
		if !isHex {
			return 0, false
		}
	}
	if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
		if len(part) <= 2 {
			return 0, false
		}
		v, err := strconv.ParseUint(part[2:], 16, 32)
		return v, err == nil
	}
	if len(part) > 1 && strings.HasPrefix(part, "0") {
		v, err := strconv.ParseUint(part[1:], 8, 32)
		return v, err == nil
	}
	v, err := strconv.ParseUint(part, 10, 32)
	return v, err == nil
}

func parseNonCanonicalIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		v, ok := parseIPComponent(p)
		if !ok {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip32 uint32
	switch len(vals) {
	case 1:
		if vals[0] > 0xffffffff {
			return netip.Addr{}, false
		}
		ip32 = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip32 = uint32((vals[0] << 24) | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip32 = uint32((vals[0] << 24) | (vals[1] << 16) | vals[2])
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return netip.Addr{}, false
			}
		}
		ip32 = uint32((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ip32)
	return netip.AddrFrom4(b), true
}

func parseAnyPolicyIP(host string) (netip.Addr, bool) {
	h := normalizePolicyHost(host)
	if h == "" {
		return netip.Addr{}, false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().WithZone(""), true
	}
	return parseNonCanonicalIPv4(h)
}

func isBlockedPolicyIP(ip netip.Addr, cidrs []netip.Prefix) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, pfx := range cidrs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func isDeniedIPOrSingleLabel(host string) bool {
	cidrs := loadDenyCIDRs()
	if len(cidrs) == 0 {
		return false
	}
	h := normalizePolicyHost(host)
	if h == "" {
		return false
	}
	if ip, ok := parseAnyPolicyIP(h); ok {
		return isBlockedPolicyIP(ip, cidrs)
	}
	return !strings.Contains(h, ".")
}

func loadDenyDomainHashes() map[string]struct{} {
	path := strings.TrimSpace(os.Getenv("ARTEX_DENY_DOMAIN_HASHES_FILE"))
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	mtime := info.ModTime().UnixNano()
	size := info.Size()

	denyDomainHashes.mu.Lock()
	defer denyDomainHashes.mu.Unlock()
	if denyDomainHashes.path == path && denyDomainHashes.modTime == mtime && denyDomainHashes.size == size && denyDomainHashes.hashes != nil {
		return denyDomainHashes.hashes
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	parsed := make(map[string]struct{})
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		h := strings.ToLower(strings.TrimSpace(line))
		if len(h) != 64 {
			continue
		}
		validHex := true
		for i := 0; i < len(h); i++ {
			c := h[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				validHex = false
				break
			}
		}
		if validHex {
			parsed[h] = struct{}{}
		}
	}
	denyDomainHashes.path = path
	denyDomainHashes.modTime = mtime
	denyDomainHashes.size = size
	denyDomainHashes.hashes = parsed
	return parsed
}

func isDeniedDomain(host string) bool {
	hashes := loadDenyDomainHashes()
	if len(hashes) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for {
		sum := sha256.Sum256([]byte(h))
		if _, blocked := hashes[hex.EncodeToString(sum[:])]; blocked {
			return true
		}
		dot := strings.IndexByte(h, '.')
		if dot < 0 || dot+1 >= len(h) {
			return false
		}
		h = h[dot+1:]
	}
}

// guardLookup resolves a name for the guard. A variable so a test can pin the
// answer without a resolver.
var guardLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

const guardLookupTimeout = 3 * time.Second

// ownListeners holds the ports this server listens on. The console port is set
// by the caller (SetOwnListener); the others register themselves while their
// listener runs.
type ownListeners struct {
	mu      sync.Mutex
	ports   map[int]int // port -> number of listeners using it
	console int
}

func (o *ownListeners) addLocked(port int) {
	if port <= 0 || port > 65535 {
		return
	}
	if o.ports == nil {
		o.ports = map[int]int{}
	}
	o.ports[port]++
}

func (o *ownListeners) removeLocked(port int) {
	if n := o.ports[port]; n <= 1 {
		delete(o.ports, port)
	} else {
		o.ports[port] = n - 1
	}
}

func (o *ownListeners) add(port int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.addLocked(port)
}

func (o *ownListeners) remove(port int) {
	if port <= 0 || port > 65535 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.removeLocked(port)
}

func (o *ownListeners) has(port int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ports[port] > 0
}

func (o *ownListeners) setConsole(port int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.console > 0 {
		o.removeLocked(o.console)
	}
	o.console = 0
	if port > 0 && port <= 65535 {
		o.console = port
		o.addLocked(port)
	}
}

// portOfAddr returns the port of a listen address ("host:port", ":port"), or 0.
func portOfAddr(addr string) int {
	_, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

// SetOwnListener names the address the console listens on, so the proxy front
// ends refuse it as a destination. A second call replaces the first; an empty
// or unusable address clears it.
func (t *Traffic) SetOwnListener(addr string) {
	t.own.setConsole(portOfAddr(addr))
}

func (t *Traffic) ownsPort(port int) bool { return t.own.has(port) }

// isLocalAddr reports whether ip reaches this machine: loopback, unspecified,
// or an address bound to one of its interfaces. IPv4-mapped forms and zones
// are normalised first.
func isLocalAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var raw net.IP
		switch v := a.(type) {
		case *net.IPNet:
			raw = v.IP
		case *net.IPAddr:
			raw = v.IP
		}
		if x, ok := netip.AddrFromSlice(raw); ok && x.Unmap().WithZone("") == ip {
			return true
		}
	}
	return false
}

// isLocalName reports whether host is "localhost" or a name below it (RFC 6761).
func isLocalName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func refuseOwn(host string, port int) error {
	return fmt.Errorf("%w: %s", ErrOwnListener, net.JoinHostPort(host, strconv.Itoa(port)))
}

// checkDest refuses host:port when it is one of this server's own listeners.
// resolve says whether a name may be resolved here: with an upstream proxy the
// name must reach that proxy unresolved, so a name is only matched lexically.
// A name that does not resolve passes: the dial fails on its own.
func (t *Traffic) checkDest(ctx context.Context, host string, port int, resolve bool) error {
	if !t.own.has(port) {
		return nil
	}
	host = strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		if isLocalAddr(ip) {
			return refuseOwn(host, port)
		}
		return nil
	}
	if isLocalName(host) {
		return refuseOwn(host, port)
	}
	if !resolve {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, guardLookupTimeout)
	defer cancel()
	addrs, err := guardLookup(ctx, host)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if isLocalAddr(a) {
			return refuseOwn(host, port)
		}
	}
	return nil
}

// checkRemote refuses a connection that actually landed on an own listener.
// It is the check that holds when the name resolved differently for the guard
// and for the dial.
func (t *Traffic) checkRemote(addr net.Addr) error {
	ta, ok := addr.(*net.TCPAddr)
	if !ok || ta == nil || !t.own.has(ta.Port) {
		return nil
	}
	if ip, ok := netip.AddrFromSlice(ta.IP); ok && isLocalAddr(ip) {
		return refuseOwn(ta.IP.String(), ta.Port)
	}
	return nil
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// guardDial wraps a dialer so it refuses own listeners before connecting and
// drops a connection that ended up on one. Used by the SOCKS5 and transparent
// front ends, which resolve names locally.
func (t *Traffic) guardDial(inner dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		proxied := t.upstream.Load() != nil
		if !proxied && strictPrivateEgress() {
			return nil, errors.New("traffic: upstream proxy required in private mode")
		}
		if host, ps, err := net.SplitHostPort(addr); err == nil {
			if isDeniedDomain(host) {
				return nil, fmt.Errorf("%w: %s", ErrBlockedDestination, addr)
			}
			if port, err := strconv.Atoi(ps); err == nil {
				if err := t.checkDest(ctx, host, port, !proxied); err != nil {
					return nil, err
				}
			}
			if isDeniedIPOrSingleLabel(host) {
				return nil, fmt.Errorf("%w: %s", ErrBlockedDestination, addr)
			}
			if resolvedHost, rerr := resolveAndVerifyPolicyDest(ctx, t.upstream.Load(), host); rerr != nil {
				return nil, rerr
			} else if resolvedHost != "" && resolvedHost != host {
				addr = net.JoinHostPort(resolvedHost, ps)
			}
		}
		conn, err := inner(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if !proxied {
			if err := t.checkRemote(conn.RemoteAddr()); err != nil {
				_ = conn.Close()
				return nil, err
			}
		}
		return conn, nil
	}
}

// proxyDestination returns the host and port the recording proxy would dial for
// req, or ok=false for a request addressed to the proxy itself.
func proxyDestination(req *http.Request) (host string, port int, ok bool) {
	hostport := ""
	if req.URL != nil {
		hostport = req.URL.Host
	}
	if hostport == "" && req.Method == http.MethodConnect {
		hostport = req.Host
	}
	if hostport == "" {
		return "", 0, false
	}
	def := "80"
	if req.Method == http.MethodConnect || (req.URL != nil && (req.URL.Scheme == "https" || req.URL.Scheme == "wss")) {
		def = "443"
	}
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		h, p = strings.Trim(hostport, "[]"), def
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, false
	}
	return h, n, true
}

// guardProxyRequest is the recording proxy's pre-dial hook. It runs for every
// plain request and every CONNECT, before any connection to the destination.
// go-mitmproxy answers 407 on a false result after the status written here is
// already out, so the client sees the 403.
func (t *Traffic) guardProxyRequest(res http.ResponseWriter, req *http.Request) (bool, error) {
	host, port, ok := proxyDestination(req)
	if !ok {
		return true, nil
	}
	if isDeniedDomain(host) {
		slog.Warn("[traffic] refused destination matching egress domain deny policy", "method", req.Method, "dest", net.JoinHostPort(host, strconv.Itoa(port)))
		res.Header().Set("Content-Type", "text/plain; charset=utf-8")
		res.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(res, "artex: destination blocked by egress policy\n")
		return false, fmt.Errorf("%w: %s", ErrBlockedDestination, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	if t.upstream.Load() == nil && strictPrivateEgress() {
		slog.Warn("[traffic] refused proxy request without upstream in private mode", "method", req.Method, "dest", net.JoinHostPort(host, strconv.Itoa(port)))
		res.Header().Set("Content-Type", "text/plain; charset=utf-8")
		res.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(res, "artex: upstream proxy required in private mode\n")
		return false, errors.New("traffic: upstream proxy required in private mode")
	}
	if err := t.checkDest(req.Context(), host, port, t.upstream.Load() == nil); err != nil {
		slog.Warn("[traffic] refused a destination that is this server's own listener", "method", req.Method, "dest", net.JoinHostPort(host, strconv.Itoa(port)))
		res.Header().Set("Content-Type", "text/plain; charset=utf-8")
		res.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(res, "artex: refused, the destination is one of this server's own listeners\n")
		return false, err
	}
	if isDeniedIPOrSingleLabel(host) {
		slog.Warn("[traffic] refused destination matching egress IP/host policy", "method", req.Method, "dest", net.JoinHostPort(host, strconv.Itoa(port)))
		res.Header().Set("Content-Type", "text/plain; charset=utf-8")
		res.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(res, "artex: destination blocked by egress policy\n")
		return false, fmt.Errorf("%w: %s", ErrBlockedDestination, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return true, nil
}

// ServerConnected drops a server connection that landed on an own listener
// although the pre-dial check passed (the name resolved differently for the
// check and for the dial). With an upstream proxy the connection leads to that
// proxy, not to the target, so there is nothing to compare.
func (s *sink) ServerConnected(cc *mproxy.ConnContext) {
	if s.t == nil || cc == nil || cc.ServerConn == nil || cc.ServerConn.Conn == nil || s.t.upstream.Load() != nil {
		return
	}
	if err := s.t.checkRemote(cc.ServerConn.Conn.RemoteAddr()); err != nil {
		slog.Warn("[traffic] dropped a server connection that reached this server's own listener", "err", err)
		_ = cc.ServerConn.Conn.Close()
	}
}
