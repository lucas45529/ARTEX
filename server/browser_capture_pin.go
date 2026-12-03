package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// While traffic capture is on, the browser MCP goes through the recording proxy,
// which answers every HTTPS site with a certificate of its own CA. Chromium does
// not read NODE_EXTRA_CA_CERTS, so the private headless browser refused all of
// them (ERR_CERT_AUTHORITY_INVALID) and no HTTPS page loaded. The shared browser
// already accepts that one CA by its key (sharedbrowser.go); the private browser
// gets the same pin here, through a Playwright MCP config file. Certificate
// checking is never switched off: a certificate of any other key is still refused.

// browserCapturePinFile is the config file, written beside the capture CA
// certificate: a directory of the server that the executor can read and not write.
const browserCapturePinFile = "browser-capture-pin.json"

// browserMCPConfigEnv is the environment variable through which Playwright MCP
// takes a config file when no --config argument names one.
const browserMCPConfigEnv = "PLAYWRIGHT_MCP_CONFIG"

const browserDisabledFeatures = "DnsOverHttps,MediaRouter,DialMediaRouteProvider,OptimizationHints,NetworkTimeServiceQuerying,Translate"

// browserHardenedLaunchArgs builds Chromium launch arguments for the private
// Playwright MCP browser: disables QUIC/WebRTC leaks, background telemetry/DNS
// features with a single coalesced --disable-features flag, forces DNS through
// the proxy when proxied or in strict private egress mode, and pins the capture
// CA SPKI when present.
func browserHardenedLaunchArgs(proxy, spki string, includeHostResolver bool) []string {
	args := []string{
		"--lang=en-US",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-crash-reporter",
		"--disable-breakpad",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-default-apps",
		"--disable-features=" + browserDisabledFeatures,
	}
	if includeHostResolver {
		_, proxyHost := browserChromiumProxy(proxy)
		args = append(args, "--host-resolver-rules="+browserHostResolverRules(proxyHost))
	}
	if spki != "" {
		args = append(args, "--ignore-certificate-errors-spki-list="+spki)
	}
	return args
}

// browserCapturePinConfig is the Playwright MCP config that hardens Chromium and
// optionally makes it accept certificates made with the key behind spki.
func browserCapturePinConfig(proxy, spki string, includeHostResolver bool) ([]byte, error) {
	return json.MarshalIndent(map[string]any{
		"browser": map[string]any{
			"launchOptions": map[string]any{
				"args": browserHardenedLaunchArgs(proxy, spki, includeHostResolver),
			},
		},
	}, "", "  ")
}

func isGeneratedBrowserPinPath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	return trimmed != "" && filepath.Base(trimmed) == browserCapturePinFile
}

func hasExternalBrowserConfigArg(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" {
			val := ""
			if i+1 < len(args) {
				val = args[i+1]
				i++
			}
			if !isGeneratedBrowserPinPath(val) {
				return true
			}
		} else if val, ok := strings.CutPrefix(a, "--config="); ok {
			if !isGeneratedBrowserPinPath(val) {
				return true
			}
		}
	}
	return false
}

func stripGeneratedBrowserConfigArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" {
			if i+1 < len(args) && isGeneratedBrowserPinPath(args[i+1]) {
				i++
				continue
			}
		} else if val, ok := strings.CutPrefix(a, "--config="); ok && isGeneratedBrowserPinPath(val) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// browserMCPForRun returns the row to connect MCP server m with for one agent run.
// The browser MCP drives the shared browser when there is one (shared, with the
// callback that revokes the run's endpoint); otherwise, and when the shared browser
// could not start (unless strict private egress forbids fallback), it starts a
// private browser, which gets the hardened launch config (and capture CA pin).
func browserMCPForRun(ctx context.Context, browser *sharedBrowser, m *db.MCPServer, ri agent.RunInfo, holder string, dataDir ...string) (dial *db.MCPServer, shared bool, revoke func(), err error) {
	dial = m
	if browser != nil && isSharedBrowserMCP(m) {
		var ensureErr error
		dial, shared, revoke, ensureErr = prepareSharedBrowserMCP(ctx, browser, m, ri, holder)
		if !shared && isStrictPrivateEgress() {
			return nil, false, nil, ensureErr
		}
		if dial == nil {
			dial = m
		}
	}
	if !shared {
		dir := ""
		if len(dataDir) > 0 {
			dir = dataDir[0]
		}
		var pinErr error
		dial, pinErr = pinCaptureCAWithDir(dial, dir)
		if pinErr != nil && isStrictPrivateEgress() {
			return nil, false, nil, pinErr
		}
	}
	return dial, shared, revoke, nil
}

// pinCaptureCA returns the row to start a private browser MCP with: the row itself,
// or, while proxy/capture or strict private egress is active, a copy that points
// Playwright MCP at the hardened config (with capture CA pin when applicable).
func pinCaptureCA(m *db.MCPServer) *db.MCPServer {
	out, _ := pinCaptureCAWithDir(m, "")
	return out
}

func pinCaptureCAWithDir(m *db.MCPServer, dataDir string) (*db.MCPServer, error) {
	if !isSharedBrowserMCP(m) {
		return m, nil
	}
	args := jsonStrSlice(m.Args)
	env := jsonStrMap(m.Env)
	proxy, caCertPath := browserMCPProxy(args, env)
	strict := isStrictPrivateEgress()
	if !strict && proxy == "" {
		return m, nil
	}
	if hasExternalBrowserConfigArg(args) {
		if caCertPath != "" {
			logExecOnce("[browser] the browser MCP has a --config of its own: the capture CA pin is not added, and HTTPS pages fail in the private browser while capture is on unless that config carries it")
		}
		return m, nil
	}
	// Playwright MCP reads one config file, and a --config argument replaces the
	// one named in the environment. Adding the pin would silently drop whatever
	// the operator's external file sets, whereas an ARTEX-generated file is refreshed.
	if envCfg := strings.TrimSpace(env[browserMCPConfigEnv]); envCfg != "" && !isGeneratedBrowserPinPath(envCfg) {
		if caCertPath != "" {
			logExecOnce("[browser] the browser MCP has a config file of its own (%s): the capture CA pin is not added, and HTTPS pages fail in the private browser while capture is on unless that config carries it", browserMCPConfigEnv)
		}
		return m, nil
	}
	var spki string
	if caCertPath != "" {
		var err error
		spki, err = certSPKIHash(caCertPath)
		if err != nil {
			logExecOnce("[browser] capture CA %q unreadable (%v): the private browser gets no pin and refuses the capture proxy's certificates", caCertPath, err)
			return m, err
		}
	}
	dir := ""
	switch {
	case caCertPath != "":
		dir = filepath.Dir(caCertPath)
	case isGeneratedBrowserPinPath(env[browserMCPConfigEnv]):
		dir = filepath.Dir(strings.TrimSpace(env[browserMCPConfigEnv]))
	case strings.TrimSpace(dataDir) != "":
		dir = strings.TrimSpace(dataDir)
	default:
		dir = os.TempDir()
	}
	path, err := writeBrowserCapturePinConfig(dir, proxy, spki, proxy != "" || strict)
	if err != nil {
		logExecOnce("[browser] capture CA pin config not written (%v): the private browser refuses the capture proxy's certificates", err)
		return m, err
	}
	cp := *m
	cleanArgs := stripGeneratedBrowserConfigArgs(args)
	cp.Args = encodeJSON(append(cleanArgs, "--config", path))
	return &cp, nil
}

// writeBrowserCapturePinConfig writes the hardened config into dir and returns its path.
// The file is replaced in one step and only when its content changes, so a browser MCP
// that is starting never reads half a file.
func writeBrowserCapturePinConfig(dir, proxy, spki string, includeHostResolver bool) (string, error) {
	want, err := browserCapturePinConfig(proxy, spki, includeHostResolver)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, browserCapturePinFile)
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, want) {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm() == 0o644 {
			return path, nil
		}
	}
	tmp, err := os.CreateTemp(dir, browserCapturePinFile+".*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	if _, err := tmp.Write(want); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// The browser MCP runs as the executor and has to read it.
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("replace %s: %w", path, err)
	}
	return path, nil
}
