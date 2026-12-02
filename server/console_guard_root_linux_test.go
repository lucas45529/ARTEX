//go:build linux

package server

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Root test of the console guard against the real socket table: a console
// listener guarded the way the binary guards it, reached by root, by another
// user and by the executor uid over every address of this machine. The executor
// probes hide the port from the command text (a variable, a forwarder), which is
// what the text rule on the port cannot see.

// consoleProbe fetches url as uid and returns curl's HTTP code ("000" for a
// connection that carried no response).
func consoleProbe(t *testing.T, uid uint32, script string, args ...string) string {
	t.Helper()
	c := exec.Command("sh", append([]string{"-c", script, "sh"}, args...)...)
	c.Dir = "/"
	c.Env = []string{"PATH=" + os.Getenv("PATH")}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{uid}}}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("probe as uid %d: %v\n%s", uid, err, out)
	}
	return strings.TrimSpace(string(out))
}

const curlCode = `curl -s -m 5 -o /dev/null -w '%{http_code}' "$1" || true`

func TestConsoleGuardRefusesExecutorAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	inner, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	ln, guarded := GuardConsoleListener(inner, ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID})
	if !guarded {
		t.Fatal("the guard is not active on Linux as root")
	}
	var hits atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "console")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	port := fmt.Sprint(inner.Addr().(*net.TCPAddr).Port)

	// Every address of this machine the console answers on.
	hosts := []string{"127.0.0.1", "localhost", "127.0.0.2"}
	if c, err := net.DialTimeout("tcp", "[::1]:"+port, time.Second); err == nil {
		c.Close()
		hosts = append(hosts, "[::1]")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			hosts = append(hosts, n.IP.String())
		}
	}
	if len(hosts) < 4 {
		t.Logf("no address besides loopback: %v", hosts)
	}

	for _, h := range hosts {
		url := "http://" + h + ":" + port + "/"
		// Controls: the same request is served for root and for another user.
		if got := consoleProbe(t, 0, curlCode, url); got != "200" {
			t.Fatalf("root to %s: HTTP %s, want 200", url, got)
		}
		if got := consoleProbe(t, 12345, curlCode, url); got != "200" {
			t.Fatalf("uid 12345 to %s: HTTP %s, want 200", url, got)
		}
		before := hits.Load()
		if got := consoleProbe(t, DefaultExecUID, curlCode, url); got != "000" {
			t.Fatalf("executor to %s: HTTP %s, want no response", url, got)
		}
		// The port only in a variable, the way the text rule was passed.
		if got := consoleProbe(t, DefaultExecUID, `P="$2"; curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$1:$P/" || true`, h, port); got != "000" {
			t.Fatalf("executor to %s with the port in a variable: HTTP %s, want no response", h, got)
		}
		if after := hits.Load(); after != before {
			t.Fatalf("executor requests to %s reached the handler %d time(s)", h, after-before)
		}
	}

	// A forwarder the executor runs on another port: whoever uses it, the
	// connection to the console is the forwarder's and is refused.
	if _, err := exec.LookPath("socat"); err != nil {
		t.Fatal("socat is missing: the forwarder case cannot run")
	}
	fwd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fwdPort := fmt.Sprint(fwd.Addr().(*net.TCPAddr).Port)
	fwd.Close()
	forwarder := exec.Command("socat", "TCP-LISTEN:"+fwdPort+",bind=127.0.0.1,reuseaddr,fork", "TCP:127.0.0.1:"+port)
	forwarder.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: DefaultExecUID, Gid: DefaultExecGID, Groups: []uint32{DefaultExecGID}}}
	if err := forwarder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { forwarder.Process.Kill(); forwarder.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+fwdPort, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("forwarder did not come up: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	before := hits.Load()
	for _, uid := range []uint32{0, DefaultExecUID} {
		if got := consoleProbe(t, uid, curlCode, "http://127.0.0.1:"+fwdPort+"/"); got != "000" {
			t.Fatalf("uid %d through the executor's forwarder: HTTP %s, want no response", uid, got)
		}
	}
	// The same forwarder run by root is not an agent process: it is served, which
	// shows the refusal above came from the owner and not from the forwarding.
	rootFwd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rootPort := fmt.Sprint(rootFwd.Addr().(*net.TCPAddr).Port)
	rootFwd.Close()
	rootForwarder := exec.Command("socat", "TCP-LISTEN:"+rootPort+",bind=127.0.0.1,reuseaddr,fork", "TCP:127.0.0.1:"+port)
	if err := rootForwarder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rootForwarder.Process.Kill(); rootForwarder.Wait() })
	served := ""
	for i := 0; i < 50 && served != "200"; i++ {
		served = consoleProbe(t, 0, curlCode, "http://127.0.0.1:"+rootPort+"/")
		if served != "200" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if served != "200" {
		t.Fatalf("root's forwarder: HTTP %s, want 200", served)
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("forwarder requests reached the handler %d time(s), want 1 (root's forwarder)", got)
	}

	// A request written and closed at once, before the server looks: with the
	// client gone its socket has no owner, and the request must not run.
	before = hits.Load()
	consoleProbe(t, DefaultExecUID, `exec bash -c 'i=0; while [ $i -lt 200 ]; do
  ( exec 3<>"/dev/tcp/127.0.0.1/$1" && printf "GET /blind HTTP/1.0\r\n\r\n" >&3 ) 2>/dev/null
  i=$((i+1)); done; true' bash "$1"`, port)
	time.Sleep(300 * time.Millisecond)
	if got := hits.Load() - before; got != 0 {
		t.Fatalf("%d blind executor request(s) reached the handler", got)
	}
	// The listener still serves the operator after all of that.
	if got := consoleProbe(t, 0, curlCode, "http://127.0.0.1:"+port+"/"); got != "200" {
		t.Fatalf("root after the refused connections: HTTP %s, want 200", got)
	}
}
