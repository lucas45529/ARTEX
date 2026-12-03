package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// writeCaptureCA writes a fresh CA certificate into dir, under the name the capture
// proxy uses, and returns its path.
func writeCaptureCA(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARTEX Test Capture CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func browserRow(args []string, env map[string]string) *db.MCPServer {
	return &db.MCPServer{ID: 2, Name: browserMCPName, Transport: "stdio", Command: "playwright-mcp", Enabled: true,
		Args: encodeJSON(args), Env: encodeJSON(env)}
}

// pinFilesIn lists what a pin attempt left in dir besides the CA certificate.
func pinFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.Name() != "mitmproxy-ca-cert.pem" {
			out = append(out, e.Name())
		}
	}
	return out
}

// pinnedArgsOf reads the Chromium arguments out of a hardened pin config file.
func pinnedArgsOf(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Browser struct {
			LaunchOptions struct {
				Args []string `json:"args"`
			} `json:"launchOptions"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("pin config is not JSON: %v\n%s", err, raw)
	}
	var whole map[string]any
	if err := json.Unmarshal(raw, &whole); err != nil {
		t.Fatal(err)
	}
	argsAny := make([]any, len(cfg.Browser.LaunchOptions.Args))
	for i, a := range cfg.Browser.LaunchOptions.Args {
		argsAny[i] = a
	}
	want := map[string]any{"browser": map[string]any{"launchOptions": map[string]any{"args": argsAny}}}
	if !reflect.DeepEqual(whole, want) {
		t.Fatalf("pin config carries unexpected keys: %s", raw)
	}
	return cfg.Browser.LaunchOptions.Args
}

func assertHardenedLaunchArgs(t *testing.T, args []string, wantSPKI, wantProxyHost string) {
	t.Helper()
	required := []string{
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
	if wantProxyHost != "" || isTorStrict() {
		required = append(required, "--host-resolver-rules="+browserHostResolverRules(wantProxyHost))
	} else {
		for _, a := range args {
			if strings.HasPrefix(a, "--host-resolver-rules=") {
				t.Fatalf("unexpected %q without proxy outside strict Tor mode in %v", a, args)
			}
		}
	}
	if wantSPKI != "" {
		required = append(required, "--ignore-certificate-errors-spki-list="+wantSPKI)
	}
	have := make(map[string]int, len(args))
	disableFeaturesCount := 0
	for _, a := range args {
		have[a]++
		if strings.HasPrefix(a, "--disable-features=") {
			disableFeaturesCount++
		}
	}
	if disableFeaturesCount != 1 {
		t.Fatalf("--disable-features count = %d, want 1 in %v", disableFeaturesCount, args)
	}
	for _, req := range required {
		if have[req] == 0 {
			t.Fatalf("missing required hardened flag %q in %v", req, args)
		}
	}
	if wantSPKI == "" {
		for _, a := range args {
			if strings.HasPrefix(a, "--ignore-certificate-errors-spki-list=") {
				t.Fatalf("unexpected SPKI pin %q when CA is absent", a)
			}
		}
	}
}

var captureArgs = []string{"--headless", "--browser", "chromium", "--proxy-server", "http://127.0.0.1:8788"}

func TestPinCaptureCA(t *testing.T) {
	t.Run("capture on: the private browser accepts the capture CA by its key", func(t *testing.T) {
		dir := t.TempDir()
		ca := writeCaptureCA(t, dir)
		spki, err := certSPKIHash(ca)
		if err != nil {
			t.Fatal(err)
		}
		row := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
		stored := string(row.Args)

		got := pinCaptureCA(row)

		path := filepath.Join(dir, browserCapturePinFile)
		wantArgs := append(append([]string{}, captureArgs...), "--config", path)
		if gotArgs := jsonStrSlice(got.Args); !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("launch arguments\n got %q\nwant %q", gotArgs, wantArgs)
		}
		assertHardenedLaunchArgs(t, pinnedArgsOf(t, path), spki, "127.0.0.1")
		// The executor reads the file and must not be able to change it.
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o644 {
			t.Fatalf("pin config mode %o, want 644", st.Mode().Perm())
		}
		// The stored row stays as the capture toggle wrote it.
		if got == row || string(row.Args) != stored {
			t.Fatalf("the stored row was changed: %s", row.Args)
		}
		if got.ID != row.ID || got.Name != row.Name || got.Command != row.Command || string(got.Env) != string(row.Env) {
			t.Fatalf("the copy differs in more than its arguments: %+v", got)
		}
		// Checking is narrowed to one key, never switched off.
		raw, _ := os.ReadFile(path)
		for _, banned := range []string{"ignore-https-errors", "ignoreHTTPSErrors", "--ignore-certificate-errors\"", "--ignore-certificate-errors ", "--allow-insecure"} {
			if strings.Contains(string(raw), banned) || strings.Contains(string(got.Args), banned) {
				t.Fatalf("%q switches certificate checking off: args %s, config %s", banned, got.Args, raw)
			}
		}
		if only := pinFilesIn(t, dir); !reflect.DeepEqual(only, []string{browserCapturePinFile}) {
			t.Fatalf("files left beside the CA: %q", only)
		}

		// A second run finds the same file and does not write it again.
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		again := pinCaptureCA(row)
		if !reflect.DeepEqual(jsonStrSlice(again.Args), wantArgs) {
			t.Fatalf("second run: %q", jsonStrSlice(again.Args))
		}
		if st, _ := os.Stat(path); !st.ModTime().Equal(old) {
			t.Fatal("an unchanged pin config was written again")
		}
	})

	t.Run("a new capture CA replaces the pin", func(t *testing.T) {
		dir := t.TempDir()
		ca := writeCaptureCA(t, dir)
		first, _ := certSPKIHash(ca)
		row := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
		pinCaptureCA(row)

		writeCaptureCA(t, dir)
		second, _ := certSPKIHash(ca)
		if first == second {
			t.Fatal("the test made the same key twice")
		}
		pinCaptureCA(row)
		path := filepath.Join(dir, browserCapturePinFile)
		assertHardenedLaunchArgs(t, pinnedArgsOf(t, path), second, "127.0.0.1")
		if only := pinFilesIn(t, dir); !reflect.DeepEqual(only, []string{browserCapturePinFile}) {
			t.Fatalf("files left beside the CA: %q", only)
		}
	})

	t.Run("a pin config another user can write is replaced", func(t *testing.T) {
		dir := t.TempDir()
		ca := writeCaptureCA(t, dir)
		row := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
		pinCaptureCA(row)
		path := filepath.Join(dir, browserCapturePinFile)
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
		pinCaptureCA(row)
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
			t.Fatalf("pin config mode %o, want 644", st.Mode().Perm())
		}
	})

	t.Run("a pin config that cannot be replaced leaves no temporary file", func(t *testing.T) {
		dir := t.TempDir()
		ca := writeCaptureCA(t, dir)
		// Something else sits where the file goes: a directory that is not empty.
		if err := os.MkdirAll(filepath.Join(dir, browserCapturePinFile, "x"), 0o755); err != nil {
			t.Fatal(err)
		}
		row := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
		if got := pinCaptureCA(row); got != row {
			t.Fatalf("row changed without a pin config: %s", got.Args)
		}
		if only := pinFilesIn(t, dir); !reflect.DeepEqual(only, []string{browserCapturePinFile}) {
			t.Fatalf("files left beside the CA: %q", only)
		}
	})

	// Every case below: the row comes back as it is and nothing is written.
	dir := t.TempDir()
	ca := writeCaptureCA(t, dir)
	notPEM := filepath.Join(t.TempDir(), "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "mitmproxy-ca-cert.pem")
	readOnly := t.TempDir()
	roCA := writeCaptureCA(t, readOnly)
	if err := os.Chmod(readOnly, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnly, 0o755) })

	other := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
	other.Name = "burp"
	httpRow := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
	httpRow.Transport = "http"
	notPlaywright := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})
	notPlaywright.Command = "some-browser-mcp"

	unchanged := []struct {
		name string
		row  *db.MCPServer
		dir  string
	}{
		{"capture off", browserRow([]string{"--headless", "--browser", "chromium"}, map[string]string{}), dir},
		{"a CA without a proxy", browserRow([]string{"--headless"}, map[string]string{"NODE_EXTRA_CA_CERTS": ca}), dir},
		{"the operator's own --config", browserRow(append(append([]string{}, captureArgs...), "--config", "/etc/pw.json"), map[string]string{"NODE_EXTRA_CA_CERTS": ca}), dir},
		{"the operator's own --config=", browserRow(append(append([]string{}, captureArgs...), "--config=/etc/pw.json"), map[string]string{"NODE_EXTRA_CA_CERTS": ca}), dir},
		{"the operator's config file in the environment", browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca, "PLAYWRIGHT_MCP_CONFIG": "/etc/pw-lock.json"}), dir},
		{"another MCP server", other, dir},
		{"another transport", httpRow, dir},
		{"another command", notPlaywright, dir},
		{"a CA file that is no certificate", browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": notPEM}), filepath.Dir(notPEM)},
		{"a missing CA file", browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": missing}), filepath.Dir(missing)},
	}
	if os.Geteuid() != 0 { // root writes into a read-only directory
		unchanged = append(unchanged, struct {
			name string
			row  *db.MCPServer
			dir  string
		}{"a directory the server cannot write", browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": roCA}), readOnly})
	}
	for _, c := range unchanged {
		t.Run("unchanged/"+c.name, func(t *testing.T) {
			stored := string(c.row.Args)
			got := pinCaptureCA(c.row)
			if got != c.row || string(got.Args) != stored {
				t.Fatalf("row changed: %s", got.Args)
			}
			if left := pinFilesIn(t, c.dir); len(left) != 0 {
				t.Fatalf("files written: %q", left)
			}
		})
	}
	// Only a named file counts: a blank variable names none, and the pin is added.
	t.Run("a blank config variable is no config file", func(t *testing.T) {
		blankDir := t.TempDir()
		blankCA := writeCaptureCA(t, blankDir)
		row := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": blankCA, "PLAYWRIGHT_MCP_CONFIG": "  "})
		want := append(append([]string{}, captureArgs...), "--config", filepath.Join(blankDir, browserCapturePinFile))
		if got := jsonStrSlice(pinCaptureCA(row).Args); !reflect.DeepEqual(got, want) {
			t.Fatalf("args %q, want %q", got, want)
		}
	})
	if pinCaptureCA(nil) != nil {
		t.Fatal("a nil row must stay nil")
	}
}

// The run assembly asks browserMCPForRun for the row to start: without a shared
// browser the browser MCP gets the pin, every other server is passed through.
func TestBrowserMCPForRunPinsThePrivateBrowser(t *testing.T) {
	dir := t.TempDir()
	ca := writeCaptureCA(t, dir)
	row := browserRow(captureArgs, map[string]string{"NODE_EXTRA_CA_CERTS": ca})

	t.Run("a proxy without a capture CA emits hardened config", func(t *testing.T) {
		cfgDir := t.TempDir()
		row := browserRow([]string{"--headless", "--browser", "chromium", "--proxy-server", "socks5h://tor:9050"}, map[string]string{})
		got, err := pinCaptureCAWithDir(row, cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(cfgDir, browserCapturePinFile)
		wantArgs := []string{"--headless", "--browser", "chromium", "--proxy-server", "socks5h://tor:9050", "--config", path}
		if gotArgs := jsonStrSlice(got.Args); !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("args = %q, want %q", gotArgs, wantArgs)
		}
		assertHardenedLaunchArgs(t, pinnedArgsOf(t, path), "", "tor")
	})

	t.Run("non-Tor private mode without proxy emits hardened config without resolver sink", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_TOR_STRICT", "")
		cfgDir := t.TempDir()
		row := browserRow([]string{"--headless", "--browser", "chromium"}, map[string]string{})
		got, err := pinCaptureCAWithDir(row, cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(cfgDir, browserCapturePinFile)
		wantArgs := []string{"--headless", "--browser", "chromium", "--config", path}
		if gotArgs := jsonStrSlice(got.Args); !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("args = %q, want %q", gotArgs, wantArgs)
		}
		assertHardenedLaunchArgs(t, pinnedArgsOf(t, path), "", "")
	})

	t.Run("strict Tor private mode without proxy emits resolver sink", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_TOR_STRICT", "1")
		cfgDir := t.TempDir()
		row := browserRow([]string{"--headless", "--browser", "chromium"}, map[string]string{})
		got, err := pinCaptureCAWithDir(row, cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(cfgDir, browserCapturePinFile)
		wantArgs := []string{"--headless", "--browser", "chromium", "--config", path}
		if gotArgs := jsonStrSlice(got.Args); !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("args = %q, want %q", gotArgs, wantArgs)
		}
		assertHardenedLaunchArgs(t, pinnedArgsOf(t, path), "", "")
	})

	dial, shared, revoke, err := browserMCPForRun(context.Background(), nil, row, agent.RunInfo{TaskID: 7}, "t7/auto")
	if err != nil {
		t.Fatalf("browserMCPForRun err = %v", err)
	}
	if shared || revoke != nil {
		t.Fatalf("no shared browser: shared %v, revoke set %v", shared, revoke != nil)
	}
	want := append(append([]string{}, captureArgs...), "--config", filepath.Join(dir, browserCapturePinFile))
	if got := jsonStrSlice(dial.Args); !reflect.DeepEqual(got, want) {
		t.Fatalf("launch arguments\n got %q\nwant %q", got, want)
	}

	other := &db.MCPServer{ID: 9, Name: "notes", Transport: "stdio", Command: "notes-mcp", Args: encodeJSON([]string{"--x"})}
	if dial, shared, revoke, err := browserMCPForRun(context.Background(), nil, other, agent.RunInfo{TaskID: 7}, "t7/auto"); err != nil || dial != other || shared || revoke != nil {
		t.Fatalf("another server was changed: %+v shared %v err %v", dial, shared, err)
	}
}
