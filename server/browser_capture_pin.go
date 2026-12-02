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

// browserCapturePinConfig is the Playwright MCP config that makes Chromium accept
// certificates made with the key behind spki, and only those.
func browserCapturePinConfig(spki string) ([]byte, error) {
	return json.MarshalIndent(map[string]any{
		"browser": map[string]any{
			"launchOptions": map[string]any{
				"args": []string{"--ignore-certificate-errors-spki-list=" + spki},
			},
		},
	}, "", "  ")
}

// browserMCPForRun returns the row to connect MCP server m with for one agent run.
// The browser MCP drives the shared browser when there is one (shared, with the
// callback that revokes the run's endpoint); otherwise, and when the shared browser
// could not start, it starts a private browser, which gets the capture CA pin. Any
// other server is returned as it is.
func browserMCPForRun(ctx context.Context, browser *sharedBrowser, m *db.MCPServer, ri agent.RunInfo, holder string) (dial *db.MCPServer, shared bool, revoke func()) {
	dial = m
	if browser != nil && isSharedBrowserMCP(m) {
		dial, shared, revoke = prepareSharedBrowserMCP(ctx, browser, m, ri, holder)
	}
	if !shared {
		dial = pinCaptureCA(dial)
	}
	return dial, shared, revoke
}

// pinCaptureCA returns the row to start a private browser MCP with: the row itself,
// or, while capture is on, a copy that points Playwright MCP at the pin config. The
// stored row is never changed. Without a pin (no capture, an unreadable CA, a config
// file that cannot be written) the row is returned as it is and the browser keeps
// refusing the proxy's certificates; a row with a --config of the operator's own is
// left alone too.
func pinCaptureCA(m *db.MCPServer) *db.MCPServer {
	if !isSharedBrowserMCP(m) {
		return m
	}
	args := jsonStrSlice(m.Args)
	env := jsonStrMap(m.Env)
	proxy, caCertPath := browserMCPProxy(args, env)
	if proxy == "" || caCertPath == "" {
		return m
	}
	for _, a := range args {
		if a == "--config" || strings.HasPrefix(a, "--config=") {
			logExecOnce("[browser] the browser MCP has a --config of its own: the capture CA pin is not added, and HTTPS pages fail in the private browser while capture is on unless that config carries it")
			return m
		}
	}
	// Playwright MCP reads one config file, and a --config argument replaces the
	// one named in the environment. Adding the pin would silently drop whatever
	// the operator's file sets (start switches that lock the browser down).
	if strings.TrimSpace(env[browserMCPConfigEnv]) != "" {
		logExecOnce("[browser] the browser MCP has a config file of its own (%s): the capture CA pin is not added, and HTTPS pages fail in the private browser while capture is on unless that config carries it", browserMCPConfigEnv)
		return m
	}
	spki, err := certSPKIHash(caCertPath)
	if err != nil {
		logExecOnce("[browser] capture CA %q unreadable (%v): the private browser gets no pin and refuses the capture proxy's certificates", caCertPath, err)
		return m
	}
	path, err := writeBrowserCapturePin(filepath.Dir(caCertPath), spki)
	if err != nil {
		logExecOnce("[browser] capture CA pin config not written (%v): the private browser refuses the capture proxy's certificates", err)
		return m
	}
	cp := *m
	cp.Args = encodeJSON(append(append([]string{}, args...), "--config", path))
	return &cp
}

// writeBrowserCapturePin writes the pin config into dir and returns its path. The
// file is replaced in one step and only when its content changes, so a browser MCP
// that is starting never reads half a file.
func writeBrowserCapturePin(dir, spki string) (string, error) {
	want, err := browserCapturePinConfig(spki)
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
