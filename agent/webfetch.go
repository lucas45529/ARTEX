package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// withWebFetch returns tools plus the WebFetch tool of an agent session. Every
// agent kind builds WebFetch here, one tool per run, so that its configuration
// can depend on the run: every redirect hop goes through the target gate
// (intercept.RedirectCheck), and every connection through the pinned dialer
// (intercept.PinnedDialer), on the client that uses proxy and on the direct
// retry client alike. ctx is the context of the run: when it carries a target
// scope the dialer never connects without one, and direct retry is disabled
// whenever a proxy is configured, ARTEX_PRIVATE_MODE=1 is set, or that scope's
// gate is on (fail-closed: never leak direct egress around a dead/refusing
// proxy). The tool is added after the session's own tools, where agentcore
// adds it, so the tool list keeps its order. caCert is the recording proxy's
// CA, trusted to verify the HTTPS it re-signs. Each call goes through the shared
// egress governor (see governedFetch). tools is not modified.
func withWebFetch(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	webFetch := actool.NewWebFetch(webFetchConfig(ctx, proxy, caCert))
	return append(tools[:len(tools):len(tools)], governedFetch{privateGuardedFetch{CoreTool: webFetch, proxy: proxy, caCert: caCert}})
}

func webFetchConfig(ctx context.Context, proxy, caCert string) actool.WebFetchConfig {
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	gated := scoped && scope.Enabled != nil && scope.Enabled()
	strict := strictPrivateEgress()
	trimmedProxy := strings.TrimSpace(proxy)
	_, proxyErr := validateEgressProxyURL(trimmedProxy)
	baseDial := intercept.PinnedDialer("WebFetch", scoped)
	dialCtx := func(dctx context.Context, network, addr string) (net.Conn, error) {
		if strict && (trimmedProxy == "" || proxyErr != nil) {
			return nil, errors.New("webfetch: egress proxy required in private mode")
		}
		if trimmedProxy != "" && proxyErr != nil {
			return nil, fmt.Errorf("webfetch: invalid proxy URL: %w", proxyErr)
		}
		return baseDial(dctx, network, addr)
	}
	return actool.WebFetchConfig{
		Proxy:              trimmedProxy,
		CACert:             caCert,
		CheckRedirect:      intercept.RedirectCheck("WebFetch"),
		DialContext:        dialCtx,
		DisableDirectRetry: trimmedProxy != "" || strict || privateModeEnabled() || gated,
	}
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func privateModeEnabled() bool {
	return envBool("ARTEX_PRIVATE_MODE")
}

func strictPrivateEgress() bool {
	return envBool("ARTEX_TOR_STRICT")
}

func validateEgressProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty proxy URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("proxy URL missing host")
	}
	return u, nil
}

func sanitizeWebSearchOpts(ws WebSearchOpts) WebSearchOpts {
	if !ws.Enabled {
		return ws
	}
	proxy := strings.TrimSpace(ws.Proxy)
	if strictPrivateEgress() {
		if _, err := validateEgressProxyURL(proxy); err != nil {
			ws.Enabled = false
			ws.Proxy = ""
			return ws
		}
	} else if proxy != "" {
		if _, err := validateEgressProxyURL(proxy); err != nil {
			ws.Enabled = false
			ws.Proxy = ""
			return ws
		}
	}
	ws.Proxy = proxy
	return ws
}

// egressGovernor resolves the governor of a WebFetch call, once per call so a
// changed noise profile applies to the next call; a test may pin it.
var egressGovernor = egress.Current

// governedFetch runs each WebFetch call as one send under the egress governor
// (off by default; then the call runs unchanged). Under a noise profile it
// paces the call by the rate, jitter and concurrency of the URL's host, and
// nothing else: WebFetch calls are neither coalesced nor cached, since each
// tool carries its own proxy and redirect and dial gate (see egress.Do).
// Norma owns the HTTP client, so redirect hops are not paced separately and a
// 429/503 is not retried.
type privateGuardedFetch struct {
	actool.CoreTool
	proxy  string
	caCert string
}

func (f privateGuardedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	strict := strictPrivateEgress()
	trimmedProxy := strings.TrimSpace(f.proxy)
	if strict {
		if trimmedProxy == "" {
			return actool.Errorf("Error: WebFetch requires an egress proxy in private mode"), nil
		}
		if _, err := validateEgressProxyURL(trimmedProxy); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: WebFetch invalid egress proxy in private mode: %v", err)), nil
		}
		if ca := strings.TrimSpace(f.caCert); ca != "" {
			if _, err := os.ReadFile(ca); err != nil {
				return actool.Errorf(fmt.Sprintf("Error: WebFetch unreadable proxy CA in private mode: %v", err)), nil
			}
		}
	} else if trimmedProxy != "" {
		if _, err := validateEgressProxyURL(trimmedProxy); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: WebFetch invalid proxy URL: %v", err)), nil
		}
		if privateModeEnabled() {
			if ca := strings.TrimSpace(f.caCert); ca != "" {
				if _, err := os.ReadFile(ca); err != nil {
					return actool.Errorf(fmt.Sprintf("Error: WebFetch unreadable proxy CA in private mode: %v", err)), nil
				}
			}
		}
	}
	return f.CoreTool.Call(ctx, input, tc)
}

type governedFetch struct {
	actool.CoreTool
}

func (f governedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return f.CoreTool.Call(ctx, input, tc)
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return f.CoreTool.Call(ctx, input, tc) // the tool reports the bad URL
	}
	return egress.Do(egressGovernor(), ctx, u, func() (actool.Result, error) {
		return f.CoreTool.Call(ctx, input, tc)
	})
}
