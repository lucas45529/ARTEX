package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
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
		Description: "Burst-replay one own request over real HTTP/2 HPACK frames. Each burst sends its headers and body in one flush per request. Only explicit host scope and own objects; GET is read-only. Writes require allow_write and own_objects. header_env names a same-header test credential; its value is never returned. Responses are status counts and bounded hashes, not findings.",
		Schema: obj(map[string]any{
			"url": str("absolute https URL"), "method": str("GET (default) or own-object write method"),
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
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return actool.Errorf("url must be an absolute https URL"), nil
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
	conn, err := raceDial(ctx, u, a.Insecure, tc)
	if err != nil {
		return actool.Errorf("dial: " + err.Error()), nil
	}
	defer conn.Close()
	preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	if _, err := io.WriteString(conn, preface); err != nil {
		return actool.Errorf("preface: " + err.Error()), nil
	}
	writer := bufio.NewWriter(conn)
	framer := http2.NewFramer(writer, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, func(hpack.HeaderField) {})
	if err := framer.WriteSettings(); err != nil {
		return actool.Errorf("settings: " + err.Error()), nil
	}
	statusCounts := map[string]int{}
	var outcomes []raceOutcome
	var nextStreamID uint32 = 1
	for iteration := 0; iteration < a.Iterations; iteration++ {
		for i := 0; i < a.Burst; i++ {
			streamID := nextStreamID
			nextStreamID += 2
			outcome := raceRoundTrip(framer, writer, u, method, key, value, a.Body, streamID)
			outcomes = append(outcomes, outcome)
			if outcome.Error != "" {
				statusCounts["error"]++
			} else {
				statusCounts[strconv.Itoa(outcome.Status)]++
			}
		}
	}
	return jsonResult(map[string]any{"requests": len(outcomes), "status_counts": statusCounts, "outcomes": outcomes})
}

func raceRoundTrip(framer *http2.Framer, writer *bufio.Writer, u *url.URL, method, key, value, body string, streamID uint32) raceOutcome {
	var headerBlock strings.Builder
	encoder := hpack.NewEncoder(&headerBlock)
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: method}, {Name: ":scheme", Value: u.Scheme},
		{Name: ":authority", Value: u.Host}, {Name: ":path", Value: u.RequestURI()},
	} {
		_ = encoder.WriteField(field)
	}
	if key != "" {
		_ = encoder.WriteField(hpack.HeaderField{Name: strings.ToLower(key), Value: value})
	}
	if body != "" {
		_ = encoder.WriteField(hpack.HeaderField{Name: "content-type", Value: "application/json"})
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: []byte(headerBlock.String()), EndHeaders: true, EndStream: body == ""}); err != nil {
		return raceOutcome{Error: err.Error()}
	}
	if body != "" {
		if err := framer.WriteData(streamID, true, []byte(body)); err != nil {
			return raceOutcome{Error: err.Error()}
		}
	}
	if err := writer.Flush(); err != nil {
		return raceOutcome{Error: err.Error()}
	}
	var status int
	var bodyBuf []byte
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return raceOutcome{Error: err.Error()}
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
			return raceOutcome{Status: status, Error: f.ErrCode.String()}
		case *http2.MetaHeadersFrame:
			if f.Header().StreamID != streamID {
				continue
			}
			for _, field := range f.Fields {
				if field.Name == ":status" {
					status, _ = strconv.Atoi(field.Value)
				}
			}
			if f.StreamEnded() && status != 0 {
				digest := sha256.Sum256(bodyBuf)
				return raceOutcome{Status: status, BodySHA256: hex.EncodeToString(digest[:])}
			}
		case *http2.DataFrame:
			if f.Header().StreamID != streamID {
				continue
			}
			if remain := 16384 - len(bodyBuf); remain > 0 {
				chunk := f.Data()
				if len(chunk) > remain {
					chunk = chunk[:remain]
				}
				bodyBuf = append(bodyBuf, chunk...)
			}
			if f.StreamEnded() && status != 0 {
				digest := sha256.Sum256(bodyBuf)
				return raceOutcome{Status: status, BodySHA256: hex.EncodeToString(digest[:])}
			}
		case *http2.RSTStreamFrame:
			if f.Header().StreamID != streamID {
				continue
			}
			digest := sha256.Sum256(bodyBuf)
			return raceOutcome{Status: status, BodySHA256: hex.EncodeToString(digest[:]), Error: f.ErrCode.String()}
		}
	}
}

func raceDial(ctx context.Context, u *url.URL, insecure bool, tc *actool.ToolContext) (net.Conn, error) {
	proxy := ""
	if tc != nil {
		for _, item := range tc.Env {
			key, value, ok := strings.Cut(item, "=")
			if ok && (key == "HTTPS_PROXY" || key == "HTTP_PROXY") {
				proxy = value
			}
		}
	}
	hostPort := u.Host
	if u.Port() == "" {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() || u.Hostname() == "localhost" {
		proxy = ""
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
			_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort)
			reader := bufio.NewReader(conn)
			status, readErr := reader.ReadString('\n')
			if readErr != nil || !strings.Contains(status, " 200 ") {
				conn.Close()
				if readErr != nil {
					err = readErr
				} else {
					err = errors.New("proxy CONNECT refused")
				}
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
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}
