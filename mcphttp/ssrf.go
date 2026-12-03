package mcphttp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// Remote MCP endpoints are configured by the operator, and persistence tools
// that change them need operator approval. This guard is not a privilege
// boundary: it is the same defence-in-depth default that notify/ uses for
// webhook delivery, so a configured URL cannot silently reach loopback,
// link-local or the cloud metadata endpoint. A local MCP server is a legitimate
// setup, hence the explicit opt-out rather than a hardcoded allowance.
const AllowLocalTargetsEnv = "ARTEX_MCP_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP mirrors notify's isBlockedDialIP. RFC1918 ranges are
// intentionally allowed: LAN MCP servers are a normal deployment, while
// loopback, link-local (including 169.254.169.254), unspecified and multicast
// are the sensitive addresses the default should refuse.
var (
	alibabaMetadataIP = net.IPv4(100, 100, 100, 200)
	_, nat64Prefix, _ = net.ParseCIDR("64:ff9b::/96")
)

func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6 must be converted back or it bypasses the IPv4 checks.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if len(ip) == net.IPv6len && nat64Prefix != nil && nat64Prefix.Contains(ip) {
		// Check the embedded IPv4 address in RFC 6052 well-known NAT64 prefix.
		return isBlockedDialIP(net.IPv4(ip[12], ip[13], ip[14], ip[15]))
	}
	if ip.Equal(alibabaMetadataIP) {
		return true
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial is a Dialer.Control hook: it sees the address actually
// dialled, so it also covers DNS rebinding and same-origin redirects.
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse mcp target address %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("mcp: refusing to dial loopback/link-local address %s (set %s=1 for a local MCP server)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") || strings.EqualFold(v, "on")
}

func isPrivateMode() bool {
	return envBool("ARTEX_PRIVATE_MODE") || envBool("ARTEX_TOR_STRICT")
}

func isLoopbackDialAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// mcpTransport is shared by the Streamable HTTP and legacy SSE clients. The
// proxy is cleared deliberately: with a proxy the dial hook would see the
// proxy's address, not the MCP endpoint, and could not enforce the guard.
func mcpTransport(insecure bool) *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	} else {
		t = t.Clone()
	}
	t.Proxy = nil
	baseDial := (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if isPrivateMode() && t.Proxy == nil && !isLoopbackDialAddr(addr) {
			return nil, fmt.Errorf("mcp: proxy required in private mode (refusing direct dial to %s)", addr)
		}
		return baseDial(ctx, network, addr)
	}
	if insecure {
		tc := &tls.Config{}
		if t.TLSClientConfig != nil {
			tc = t.TLSClientConfig.Clone()
		}
		tc.InsecureSkipVerify = true //nolint:gosec // explicit opt-out for self-signed MCP servers
		t.TLSClientConfig = tc
	}
	return t
}
