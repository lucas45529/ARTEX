package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type raceRequest struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Scope      string `json:"scope"`
	HeaderEnv  string `json:"header_env"`
	Body       string `json:"body"`
	Burst      int    `json:"burst"`
	Iterations int    `json:"iterations"`
	AllowWrite bool   `json:"allow_write"`
	OwnObjects bool   `json:"own_objects"`
	Insecure   bool   `json:"insecure"`
}

type raceOutcome struct {
	Status     int    `json:"status"`
	BodySHA256 string `json:"body_sha256"`
	Error      string `json:"error,omitempty"`
}

func (t *ToolSet) raceReplay() actool.CoreTool {
	const name = "red_race"
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "Burst-replay one own request with last-byte synchronization over HTTP/2 HPACK frames (https) or concurrent HTTP/1.1 barrier release (http). Only explicit host scope and own objects; GET is read-only. Writes require allow_write and own_objects. header_env names a same-header test credential; its value is never returned. Responses are status counts and bounded hashes, not findings.",
		Schema: obj(map[string]any{
			"url": str("absolute http or https URL"), "method": str("GET (default) or own-object write method"),
			"scope": str("exact host[:port] regex, required"), "header_env": str("environment variable with Header: value"),
			"body": str("optional request body"), "burst": intp("requests per burst, 1-32 (default 8)"),
			"iterations": intp("bursts, 1-5 (default 1)"), "allow_write": map[string]any{"type": "boolean"},
			"own_objects": map[string]any{"type": "boolean"}, "insecure": map[string]any{"type": "boolean"},
		}, "url", "scope"),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a raceRequest
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("invalid input: " + err.Error()), nil
				}
				return runRaceReplay(ctx, a, tc)
			})(ctx, in)
		},
	})
}

func raceHeader(name string) (string, string, error) {
	if name == "" {
		return "", "", nil
	}
	raw := os.Getenv(name)
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return "", "", errors.New("header_env must contain exactly 'Name: value' without newlines")
	}
	key, value, ok := strings.Cut(raw, ":")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	if !ok || key == "" || value == "" {
		return "", "", errors.New("header_env must contain exactly 'Name: value'")
	}
	return key, value, nil
}

func runRaceReplay(ctx context.Context, a raceRequest, tc *actool.ToolContext) (actool.Result, error) {
	u, err := url.Parse(a.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return actool.Errorf("url must be an absolute http or https URL"), nil
	}
	if a.Scope == "" {
		return actool.Errorf("scope is required"), nil
	}
	scope, err := regexp.Compile(a.Scope)
	if err != nil {
		return actool.Errorf("invalid scope regex"), nil
	}
	if !scope.MatchString(u.Host) {
		return actool.Errorf("URL host is outside scope"), nil
	}
	method := strings.ToUpper(a.Method)
	if method == "" {
		method = "GET"
	}
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return actool.Errorf("unsupported method"), nil
	}
	if method != "GET" && !(a.AllowWrite && a.OwnObjects) {
		return actool.Errorf("write methods require allow_write and own_objects"), nil
	}
	if a.Burst == 0 {
		a.Burst = 8
	}
	if a.Burst < 1 || a.Burst > 32 || a.Iterations < 0 || a.Iterations > 5 {
		return actool.Errorf("burst must be 1-32 and iterations 1-5"), nil
	}
	if a.Iterations == 0 {
		a.Iterations = 1
	}
	key, value, err := raceHeader(a.HeaderEnv)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}

	var outcomes []raceOutcome
	if u.Scheme == "http" {
		outcomes, err = runRaceReplayHTTP1(ctx, u, a.URL, method, key, value, a.Body, a.Burst, a.Iterations, tc)
	} else {
		outcomes, err = runRaceReplayHTTP2(ctx, u, method, key, value, a.Body, a.Burst, a.Iterations, a.Insecure, tc)
	}
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	statusCounts := map[string]int{}
	for _, outcome := range outcomes {
		if outcome.Error != "" {
			statusCounts["error"]++
		} else {
			statusCounts[strconv.Itoa(outcome.Status)]++
		}
	}
	return jsonResult(map[string]any{"requests": len(outcomes), "status_counts": statusCounts, "outcomes": outcomes})
}

type raceStreamState struct {
	outcome raceOutcome
	bodyBuf []byte
	done    bool
}

func runRaceReplayHTTP2(ctx context.Context, u *url.URL, method, key, value, body string, burst, iterations int, insecure bool, tc *actool.ToolContext) ([]raceOutcome, error) {
	conn, err := raceDial(ctx, u, insecure, tc)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	if _, err := io.WriteString(conn, preface); err != nil {
		return nil, fmt.Errorf("preface: %w", err)
	}
	writer := bufio.NewWriter(conn)
	framer := http2.NewFramer(writer, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, func(hpack.HeaderField) {})
	if err := framer.WriteSettings(); err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return nil, fmt.Errorf("settings flush: %w", err)
	}

	var headerBlock bytes.Buffer
	encoder := hpack.NewEncoder(&headerBlock)
	encodeHeaders := func() []byte {
		headerBlock.Reset()
		for _, field := range []hpack.HeaderField{
			{Name: ":method", Value: method},
			{Name: ":scheme", Value: u.Scheme},
			{Name: ":authority", Value: u.Host},
			{Name: ":path", Value: u.RequestURI()},
		} {
			_ = encoder.WriteField(field)
		}
		if key != "" {
			_ = encoder.WriteField(hpack.HeaderField{Name: strings.ToLower(key), Value: value})
		}
		if body != "" {
			_ = encoder.WriteField(hpack.HeaderField{Name: "content-type", Value: "application/json"})
		}
		return headerBlock.Bytes()
	}

	outcomes := make([]raceOutcome, 0, burst*iterations)
	var nextStreamID uint32 = 1
	for iteration := 0; iteration < iterations; iteration++ {
		if iteration > 0 && conn == nil {
			conn, err = raceDial(ctx, u, insecure, tc)
			if err != nil {
				return nil, fmt.Errorf("dial: %w", err)
			}
			defer conn.Close()
			stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stopCancel()
			if _, err := io.WriteString(conn, preface); err != nil {
				return nil, fmt.Errorf("preface: %w", err)
			}
			writer = bufio.NewWriter(conn)
			framer = http2.NewFramer(writer, conn)
			framer.ReadMetaHeaders = hpack.NewDecoder(4096, func(hpack.HeaderField) {})
			if err := framer.WriteSettings(); err != nil {
				return nil, fmt.Errorf("settings: %w", err)
			}
			if err := writer.Flush(); err != nil {
				return nil, fmt.Errorf("settings flush: %w", err)
			}
			nextStreamID = 1
		}
		goAwaySeen := false
		streamIDs := make([]uint32, burst)
		for i := 0; i < burst; i++ {
			streamIDs[i] = nextStreamID
			nextStreamID += 2
		}

		// Last-byte-sync burst:
		// 1) For non-empty bodies, send HEADERS + DATA(body[:n-1], endStream=false) for all
		//    streams and flush so the server buffers every request before the barrier.
		// 2) Send all final-byte DATA(body[n-1:], endStream=true) frames (or all
		//    HEADERS(endStream=true) frames for empty body) in ONE writer.Flush().
		var sendErr error
		if len(body) > 0 {
			bodyBytes := []byte(body)
			prefix := bodyBytes[:len(bodyBytes)-1]
			lastByte := bodyBytes[len(bodyBytes)-1:]
			for _, sid := range streamIDs {
				if err := framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      sid,
					BlockFragment: encodeHeaders(),
					EndHeaders:    true,
					EndStream:     false,
				}); err != nil {
					sendErr = err
					break
				}
				if len(prefix) > 0 {
					if err := framer.WriteData(sid, false, prefix); err != nil {
						sendErr = err
						break
					}
				}
			}
			if sendErr == nil {
				sendErr = writer.Flush()
			}
			if sendErr == nil {
				for _, sid := range streamIDs {
					if err := framer.WriteData(sid, true, lastByte); err != nil {
						sendErr = err
						break
					}
				}
			}
			if sendErr == nil {
				sendErr = writer.Flush()
			}
		} else {
			for _, sid := range streamIDs {
				if err := framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      sid,
					BlockFragment: encodeHeaders(),
					EndHeaders:    true,
					EndStream:     true,
				}); err != nil {
					sendErr = err
					break
				}
			}
			if sendErr == nil {
				sendErr = writer.Flush()
			}
		}
		if sendErr != nil {
			for range streamIDs {
				outcomes = append(outcomes, raceOutcome{Error: sendErr.Error()})
			}
			return outcomes, nil
		}

		states := make(map[uint32]*raceStreamState, burst)
		outcomesByStream := make(map[uint32]*raceOutcome, burst)
		for _, sid := range streamIDs {
			st := &raceStreamState{}
			states[sid] = st
			outcomesByStream[sid] = &st.outcome
		}
		finishStream := func(st *raceStreamState, errMsg string) {
			if st.done {
				return
			}
			digest := sha256.Sum256(st.bodyBuf)
			st.outcome.BodySHA256 = hex.EncodeToString(digest[:])
			if errMsg != "" {
				st.outcome.Error = errMsg
			}
			st.done = true
		}

		remaining := burst
		for remaining > 0 {
			frame, err := framer.ReadFrame()
			if err != nil {
				for _, sid := range streamIDs {
					st := states[sid]
					if !st.done {
						finishStream(st, err.Error())
						remaining--
					}
				}
				break
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = framer.WriteSettingsAck()
					_ = writer.Flush()
				}
			case *http2.PingFrame:
				if !f.IsAck() {
					_ = framer.WritePing(true, f.Data)
					_ = writer.Flush()
				}
			case *http2.GoAwayFrame:
				goAwaySeen = true
				for _, sid := range streamIDs {
					st := states[sid]
					if !st.done && (sid > f.LastStreamID || f.ErrCode != http2.ErrCodeNo) {
						finishStream(st, f.ErrCode.String())
						remaining--
					}
				}
			case *http2.MetaHeadersFrame:
				sid := f.Header().StreamID
				st := states[sid]
				if st == nil || st.done {
					continue
				}
				var status int
				for _, field := range f.Fields {
					if field.Name == ":status" {
						status, _ = strconv.Atoi(field.Value)
					}
				}
				if status >= 200 || (status != 0 && st.outcome.Status == 0) {
					st.outcome.Status = status
				}
				if f.StreamEnded() && st.outcome.Status != 0 {
					finishStream(st, "")
					remaining--
				}
			case *http2.DataFrame:
				sid := f.Header().StreamID
				chunk := f.Data()
				if n := len(chunk); n > 0 {
					_ = framer.WriteWindowUpdate(0, uint32(n))
					if !f.StreamEnded() {
						_ = framer.WriteWindowUpdate(sid, uint32(n))
					}
					_ = writer.Flush()
				}
				st := states[sid]
				if st == nil || st.done {
					continue
				}
				if remain := 16384 - len(st.bodyBuf); remain > 0 {
					if len(chunk) > remain {
						chunk = chunk[:remain]
					}
					st.bodyBuf = append(st.bodyBuf, chunk...)
				}
				if f.StreamEnded() && st.outcome.Status != 0 {
					finishStream(st, "")
					remaining--
				}
			case *http2.RSTStreamFrame:
				sid := f.Header().StreamID
				st := states[sid]
				if st == nil || st.done {
					continue
				}
				finishStream(st, f.ErrCode.String())
				remaining--
			}
		}

		for _, sid := range streamIDs {
			outcomes = append(outcomes, *outcomesByStream[sid])
		}
		if goAwaySeen && iteration+1 < iterations {
			_ = conn.Close()
			conn = nil
		}
	}
	return outcomes, nil
}

func runRaceReplayHTTP1(ctx context.Context, u *url.URL, rawURL, method, key, value, body string, burst, iterations int, tc *actool.ToolContext) ([]raceOutcome, error) {
	proxy := raceProxy(u, tc)
	dialAddr := u.Host
	if u.Port() == "" {
		dialAddr = net.JoinHostPort(u.Hostname(), "80")
	}
	viaProxy := false
	if proxy != "" {
		pu, parseErr := url.Parse(proxy)
		if parseErr != nil || pu.Host == "" {
			return nil, errors.New("invalid HTTP_PROXY")
		}
		dialAddr = pu.Host
		viaProxy = true
	}

	reqTmpl, err := http.NewRequest(method, rawURL, strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	reqTmpl.Close = true
	if key != "" {
		reqTmpl.Header.Set(key, value)
	}
	if body != "" {
		reqTmpl.Header.Set("Content-Type", "application/json")
	}
	var rawBuf bytes.Buffer
	if viaProxy {
		err = reqTmpl.WriteProxy(&rawBuf)
	} else {
		err = reqTmpl.Write(&rawBuf)
	}
	if err != nil {
		return nil, fmt.Errorf("serialize request: %w", err)
	}
	rawReq := rawBuf.Bytes()
	prefix := rawReq[:len(rawReq)-1]
	lastByte := rawReq[len(rawReq)-1:]

	outcomes := make([]raceOutcome, 0, burst*iterations)
	for iteration := 0; iteration < iterations; iteration++ {
		iterOutcomes := make([]raceOutcome, burst)
		var ready sync.WaitGroup
		ready.Add(burst)
		release := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(burst)

		for i := 0; i < burst; i++ {
			idx := i
			go func() {
				defer wg.Done()
				conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", dialAddr)
				if err != nil {
					iterOutcomes[idx] = raceOutcome{Error: err.Error()}
					ready.Done()
					<-release
					return
				}
				stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stopCancel()
				defer conn.Close()

				if _, err := conn.Write(prefix); err != nil {
					iterOutcomes[idx] = raceOutcome{Error: err.Error()}
					ready.Done()
					<-release
					return
				}
				ready.Done()
				<-release

				if _, err := conn.Write(lastByte); err != nil {
					iterOutcomes[idx] = raceOutcome{Error: err.Error()}
					return
				}
				resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method, Close: true})
				if err != nil {
					iterOutcomes[idx] = raceOutcome{Error: err.Error()}
					return
				}
				defer resp.Body.Close()
				bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16384))
				if readErr != nil {
					iterOutcomes[idx] = raceOutcome{Status: resp.StatusCode, Error: readErr.Error()}
					return
				}
				digest := sha256.Sum256(bodyBytes)
				iterOutcomes[idx] = raceOutcome{
					Status:     resp.StatusCode,
					BodySHA256: hex.EncodeToString(digest[:]),
				}
			}()
		}

		ready.Wait()
		close(release)
		wg.Wait()
		outcomes = append(outcomes, iterOutcomes...)
	}
	return outcomes, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func raceProxy(u *url.URL, tc *actool.ToolContext) string {
	var httpsProxy, httpProxy string
	if tc != nil {
		for _, item := range tc.Env {
			key, value, ok := strings.Cut(item, "=")
			if !ok || strings.TrimSpace(value) == "" {
				continue
			}
			switch strings.ToUpper(key) {
			case "HTTPS_PROXY":
				httpsProxy = value
			case "HTTP_PROXY":
				httpProxy = value
			}
		}
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() || strings.EqualFold(u.Hostname(), "localhost") {
		return ""
	}
	if strings.EqualFold(u.Scheme, "http") {
		if httpProxy != "" {
			return httpProxy
		}
		return httpsProxy
	}
	if httpsProxy != "" {
		return httpsProxy
	}
	return httpProxy
}

func raceDial(ctx context.Context, u *url.URL, insecure bool, tc *actool.ToolContext) (net.Conn, error) {
	proxy := raceProxy(u, tc)
	hostPort := u.Host
	if u.Port() == "" {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	var conn net.Conn
	var err error
	if proxy != "" {
		pu, parseErr := url.Parse(proxy)
		if parseErr != nil || pu.Host == "" {
			return nil, errors.New("invalid HTTPS_PROXY")
		}
		conn, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", pu.Host)
		if err == nil {
			stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, werr := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort); werr != nil {
				stopCancel()
				_ = conn.Close()
				return nil, werr
			}
			reader := bufio.NewReader(conn)
			status, readErr := reader.ReadString('\n')
			if readErr != nil || !strings.Contains(status, " 200 ") {
				stopCancel()
				_ = conn.Close()
				if readErr != nil {
					return nil, readErr
				}
				return nil, errors.New("proxy CONNECT refused")
			}
			for {
				line, hErr := reader.ReadString('\n')
				if hErr != nil {
					stopCancel()
					_ = conn.Close()
					return nil, hErr
				}
				if line == "\r\n" || line == "\n" {
					break
				}
			}
			_ = conn.SetDeadline(time.Time{})
			stopCancel()
			if reader.Buffered() > 0 {
				conn = &bufferedConn{Conn: conn, r: reader}
			}
		}
	} else {
		conn, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", hostPort)
	}
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), NextProtos: []string{"h2"}, InsecureSkipVerify: insecure}) //nolint:gosec // explicit opt-in for a staging host.
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("server negotiated %q instead of h2", proto)
	}
	return tlsConn, nil
}
