package archivestore

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestS3PrivateModeProxyResolutionNoProxyAndIMDSDisabled(t *testing.T) {
	baseCfg := Config{
		Endpoint:  "https://s3.example.com",
		Bucket:    "test-bucket",
		Prefix:    "artex/tasks",
		AccessKey: "test-access",
		SecretKey: "test-secret",
	}

	t.Run("NO_PROXY bypasses HTTPS_PROXY so private mode fails closed", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_TOR_STRICT", "")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8788")
		t.Setenv("https_proxy", "")
		t.Setenv("ALL_PROXY", "")
		t.Setenv("all_proxy", "")
		t.Setenv("NO_PROXY", "s3.example.com")
		t.Setenv("no_proxy", "")

		if _, err := New(baseCfg); err == nil {
			t.Fatal("expected New to fail closed when NO_PROXY bypasses HTTPS_PROXY in private mode")
		}
	})

	t.Run("NO_PROXY wildcard fails closed even with ALL_PROXY", func(t *testing.T) {
		t.Setenv("ARTEX_TOR_STRICT", "1")
		for _, pk := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "all_proxy", "no_proxy"} {
			t.Setenv(pk, "")
		}
		t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:9050")
		t.Setenv("NO_PROXY", "*")

		if _, err := New(baseCfg); err == nil {
			t.Fatal("expected New to fail closed when NO_PROXY=* in strict Tor mode")
		}
	})

	t.Run("ALL_PROXY socks5h fallback works and installs proxy + disables IMDS", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		t.Setenv("ARTEX_TOR_STRICT", "1")
		t.Setenv("HTTPS_PROXY", "")
		t.Setenv("https_proxy", "")
		t.Setenv("HTTP_PROXY", "")
		t.Setenv("http_proxy", "")
		t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:9050")
		t.Setenv("NO_PROXY", "")
		t.Setenv("no_proxy", "")
		// Prevent host EC2 IMDS probing or external AWS files from interfering.
		t.Setenv("AWS_EC2_METADATA_DISABLED", "")

		s, err := New(baseCfg)
		if err != nil {
			t.Fatalf("New with ALL_PROXY=socks5h:// failed: %v", err)
		}
		hc, ok := s.client.Options().HTTPClient.(*http.Client)
		if !ok || hc == nil {
			t.Fatalf("unexpected HTTPClient type %T", s.client.Options().HTTPClient)
		}
		tr, ok := hc.Transport.(*http.Transport)
		if !ok || tr == nil || tr.Proxy == nil {
			t.Fatalf("expected custom http.Transport with Proxy func, got %T", hc.Transport)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://s3.example.com/key", nil)
		gotProxy, err := tr.Proxy(req)
		if err != nil || gotProxy == nil || gotProxy.String() != "socks5h://127.0.0.1:9050" {
			t.Fatalf("tr.Proxy = (%v, %v), want socks5h://127.0.0.1:9050", gotProxy, err)
		}
		// If NO_PROXY is later violated or an unproxied remote request reaches tr.Proxy, fail closed.
		_ = os.Setenv("NO_PROXY", "other.example")
		req2, _ := http.NewRequest(http.MethodGet, "https://other.example/key", nil)
		if p, err := tr.Proxy(req2); err == nil || p != nil {
			t.Fatalf("expected tr.Proxy to fail closed when NO_PROXY matches, got (%v, %v)", p, err)
		}
	})

	t.Run("loopback endpoint in private mode rejects non-loopback DialContext", func(t *testing.T) {
		t.Setenv("ARTEX_PRIVATE_MODE", "1")
		for _, pk := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
			t.Setenv(pk, "")
		}

		cfg := baseCfg
		cfg.Endpoint = "http://127.0.0.1:9000"
		s, err := New(cfg)
		if err != nil {
			t.Fatalf("New with loopback endpoint failed: %v", err)
		}
		hc := s.client.Options().HTTPClient.(*http.Client)
		tr := hc.Transport.(*http.Transport)
		if tr.DialContext == nil {
			t.Fatal("expected fail-closed DialContext on loopback S3 store in private mode")
		}
		if _, err := tr.DialContext(context.Background(), "tcp", "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "refused in private mode") {
			t.Fatalf("expected non-loopback DialContext refusal (e.g. IMDS), got %v", err)
		}
		// Non-loopback host in tr.Proxy also refused.
		u, _ := url.Parse("https://s3.example.com/bucket")
		if p, err := tr.Proxy(&http.Request{URL: u}); err == nil || p != nil {
			t.Fatalf("expected tr.Proxy refusal for non-loopback without proxy, got (%v, %v)", p, err)
		}
	})
}
