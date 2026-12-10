package traffic

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func openBridgeTestConn(t *testing.T, idle time.Duration, onAccept func(net.Conn)) net.Conn {
	t.Helper()

	prev := bridgeIdleTimeout
	bridgeIdleTimeout = idle
	t.Cleanup(func() { bridgeIdleTimeout = prev })

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = targetLn.Close() })

	go func() {
		c, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		onAccept(c)
	}()

	targetAddr := targetLn.Addr().String()
	_, portStr, _ := net.SplitHostPort(targetAddr)
	const remoteHost = "stream.example.invalid"
	socksAddr, _, _ := startMockUpstreamSOCKS5(t, "", "", remoteHost, targetAddr)

	tr := &Traffic{closed: make(chan struct{})}
	if err := tr.SetUpstreamProxy("socks5h://" + socksAddr); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	t.Cleanup(func() {
		tr.bridgeMu.Lock()
		b := tr.bridge
		tr.bridge = nil
		tr.bridgeMu.Unlock()
		if b != nil {
			_ = b.Close()
		}
	})

	bridgeURL, err := tr.ensureUpstreamBridge()
	if err != nil {
		t.Fatalf("ensureUpstreamBridge: %v", err)
	}

	c, err := net.DialTimeout("tcp", bridgeURL.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	pw, _ := bridgeURL.User.Password()
	auth := base64.StdEncoding.EncodeToString([]byte(bridgeURL.User.Username() + ":" + pw))
	connectTarget := net.JoinHostPort(remoteHost, portStr)
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", connectTarget, connectTarget, auth)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	_ = c.SetDeadline(time.Time{})
	return &bufferedConn{Conn: c, r: br}
}

func TestUpstreamBridgeBidirectionalIdleKeepsOneWayStreamAlive(t *testing.T) {
	const chunks = 12
	conn := openBridgeTestConn(t, 150*time.Millisecond, func(srv net.Conn) {
		r := bufio.NewReader(srv)
		line, err := r.ReadString('\n')
		if err != nil || line != "PING\n" {
			return
		}
		for i := range chunks {
			time.Sleep(40 * time.Millisecond)
			if _, err := fmt.Fprintf(srv, "chunk-%d\n", i); err != nil {
				return
			}
		}
	})

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "PING\n"); err != nil {
		t.Fatalf("write PING: %v", err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll one-way stream failed: %v (got %q)", err, string(raw))
	}
	got := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(got) != chunks {
		t.Fatalf("received %d chunks (%q), want %d", len(got), string(raw), chunks)
	}
	for i := range chunks {
		if want := "chunk-" + strconv.Itoa(i); got[i] != want {
			t.Fatalf("chunk[%d] = %q, want %q", i, got[i], want)
		}
	}
}

func TestUpstreamBridgeTrulyIdleTunnelCloses(t *testing.T) {
	serverDone := make(chan struct{})
	conn := openBridgeTestConn(t, 150*time.Millisecond, func(srv net.Conn) {
		defer close(serverDone)
		_, _ = io.Copy(io.Discard, srv)
	})

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	start := time.Now()
	_, err := conn.Read(buf)
	elapsed := time.Since(start)
	if err != io.EOF {
		t.Fatalf("expected io.EOF on truly idle tunnel, got err=%v after %v", err, elapsed)
	}
	if elapsed < 100*time.Millisecond || elapsed > 1*time.Second {
		t.Fatalf("idle close elapsed = %v, want within [100ms, 1s]", elapsed)
	}
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("server half of idle tunnel did not close within 1s")
	}
}
