package agent

import (
	"slices"
	"strings"
	"testing"
)

func TestProxyEnvClearsNoProxyWhenRecording(t *testing.T) {
	env := ProxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	if !slices.Contains(env, "NO_PROXY=") {
		t.Fatalf("ProxyEnv with caCert missing NO_PROXY=: %v", env)
	}
	if !slices.Contains(env, "no_proxy=") {
		t.Fatalf("ProxyEnv with caCert missing no_proxy=: %v", env)
	}
}

func TestProxyEnvOmitsNoProxyWithoutCACert(t *testing.T) {
	for _, proxy := range []string{"http://127.0.0.1:8788", "socks5://10.0.0.1:1080"} {
		env := ProxyEnv(proxy, "")
		for _, kv := range env {
			k, _, _ := strings.Cut(kv, "=")
			if strings.EqualFold(k, "NO_PROXY") {
				t.Fatalf("ProxyEnv(%q, \"\") must not inject %q: %v", proxy, kv, env)
			}
		}
	}
}

func TestWorkerDefaultTmplRetainsMarkersAndSpeedDiscipline(t *testing.T) {
	for _, marker := range []string{
		"wait_for_lease",
		"ingest_scan_output",
		"ingest_bbot",
		"knowledge_lookup",
		"timeout can outlive",
		"prefer the smaller variant that lands",
		"Execution speed & timeout discipline",
		"-maxtime 20",
		"<=150 targeted paths",
		"Never sleep >10s in Bash",
		"Prefer concise Python scripts over slow serial curl loops",
	} {
		if !strings.Contains(workerDefaultTmpl, marker) {
			t.Errorf("workerDefaultTmpl missing marker %q", marker)
		}
	}
}
