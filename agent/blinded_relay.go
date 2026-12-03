package agent

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/privvault"
)

const (
	blindedRelaySealedReqCT    = "application/vnd.artex-sealed+bin"
	blindedRelaySealedStreamCT = "application/vnd.artex-sealed-stream+bin"
)

// blindedRelayError is raised by the blinded-relay transport itself. Its message
// never includes the relay URL, host, or upstream payload so Tor/.onion endpoints
// and upstream details cannot leak through surfaced error text.
type blindedRelayError struct{ msg string }

func (e *blindedRelayError) Error() string { return e.msg }

// ParseBlindedRelayHeaders parses optional newline-separated headers for a
// blinded-relay profile. Only X-Artex-Relay-PubKey: <base64-32B> is permitted;
// empty input returns (nil, nil) for unsealed mode (e.g. over Tor .onion).
func ParseBlindedRelayHeaders(raw string) (*ecdh.PublicKey, error) {
	if len(raw) > 8192 {
		return nil, errors.New("blinded relay headers exceed 8 KiB")
	}
	var pub *ecdh.PublicKey
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if !ok || !validHeaderName(name) || !validHeaderValue(value) {
			return nil, errors.New("invalid blinded relay header")
		}
		if !strings.EqualFold(name, "X-Artex-Relay-PubKey") {
			return nil, fmt.Errorf("unsupported blinded relay header %q (only X-Artex-Relay-PubKey is allowed)", name)
		}
		if pub != nil {
			return nil, errors.New("duplicate X-Artex-Relay-PubKey header")
		}
		parsed, err := privvault.ParsePublicKey(value)
		if err != nil {
			return nil, fmt.Errorf("invalid X-Artex-Relay-PubKey: %w", err)
		}
		pub = parsed
	}
	return pub, nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func isOnionHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return strings.HasSuffix(h, ".onion")
}

func validateBlindedRelay(baseURL, token, model, headers string) (*ecdh.PublicKey, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("blinded relay requires a valid HTTPS, .onion, or localhost HTTP base URL")
	}
	host := strings.ToLower(u.Hostname())
	switch u.Scheme {
	case "https":
	case "http":
		if !isOnionHost(host) && !isLoopbackHost(host) {
			return nil, errors.New("blinded relay blocks clearnet http:// URLs (use https://, http://*.onion, or localhost)")
		}
	default:
		return nil, errors.New("blinded relay requires an https://, http://*.onion, or localhost HTTP base URL")
	}
	if !validHeaderValue(strings.TrimSpace(token)) {
		return nil, errors.New("blinded relay requires a bearer token")
	}
	if strings.TrimSpace(model) == "" || strings.ContainsAny(model, "?#\r\n") {
		return nil, errors.New("blinded relay requires a valid model alias")
	}
	return ParseBlindedRelayHeaders(headers)
}

type blindedRelayTransport struct {
	base     http.RoundTripper
	relayPub *ecdh.PublicKey
}

type sealedStreamReadCloser struct {
	io.Reader
	closer  io.Closer
	respKey []byte
}

func (s *sealedStreamReadCloser) Close() error {
	privvault.ZeroBytes(s.respKey)
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}

func (t *blindedRelayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(req.URL.Path, "/chat/completions") {
		return nil, &blindedRelayError{"unexpected blinded relay request path"}
	}

	if t.relayPub == nil {
		q := req.Clone(req.Context())
		q.Header = minimalRelayHeaders(req.Header)
		resp, err := t.base.RoundTrip(q)
		if err != nil {
			return nil, &blindedRelayError{"blinded relay request failed"}
		}
		if resp.StatusCode >= 400 {
			return sanitizedRelayErrorResponse(resp), nil
		}
		return resp, nil
	}

	var plainBody []byte
	if req.Body != nil {
		var err error
		plainBody, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, &blindedRelayError{"failed to read blinded relay request body"}
		}
	}
	defer privvault.ZeroBytes(plainBody)

	sealed, ephPubB64, respKey, err := privvault.SealRequest(t.relayPub, "/v1/chat/completions", plainBody)
	if err != nil {
		return nil, &blindedRelayError{"failed to seal blinded relay request"}
	}

	q := req.Clone(req.Context())
	q.Body = io.NopCloser(bytes.NewReader(sealed))
	q.ContentLength = int64(len(sealed))
	q.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sealed)), nil }
	q.Header = minimalRelayHeaders(req.Header)
	q.Header.Set("Content-Type", blindedRelaySealedReqCT)
	q.Header.Set("X-Artex-Envelope", "v1")
	q.Header.Set("X-Artex-Ephemeral-Key", ephPubB64)

	resp, err := t.base.RoundTrip(q)
	if err != nil {
		privvault.ZeroBytes(respKey)
		return nil, &blindedRelayError{"blinded relay request failed"}
	}

	ctMedia, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if strings.EqualFold(ctMedia, blindedRelaySealedStreamCT) {
		innerCT, _, _ := mime.ParseMediaType(resp.Header.Get("X-Artex-Inner-Content-Type"))
		if innerCT != "application/json" && innerCT != "text/event-stream" {
			privvault.ZeroBytes(respKey)
			_ = resp.Body.Close()
			return nil, &blindedRelayError{"blinded relay returned invalid inner content type"}
		}
		out := *resp
		out.Header = cloneHeader(resp.Header)
		out.Header.Set("Content-Type", innerCT)
		out.Header.Del("Content-Length")
		out.ContentLength = -1
		out.Body = &sealedStreamReadCloser{
			Reader:  privvault.NewSealedStreamReader(resp.Body, respKey),
			closer:  resp.Body,
			respKey: respKey,
		}
		return &out, nil
	}

	privvault.ZeroBytes(respKey)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_ = resp.Body.Close()
		return nil, &blindedRelayError{"blinded relay returned unsealed HTTP 2xx response"}
	}
	return sanitizedRelayErrorResponse(resp), nil
}

func minimalRelayHeaders(src http.Header) http.Header {
	dst := make(http.Header)
	if auth := src.Get("Authorization"); auth != "" {
		dst.Set("Authorization", auth)
	}
	if ct := src.Get("Content-Type"); ct != "" {
		dst.Set("Content-Type", ct)
	}
	if acc := src.Get("Accept"); acc != "" {
		dst.Set("Accept", acc)
	}
	// Empty User-Agent stops net/http from injecting Go-http-client/1.1.
	dst.Set("User-Agent", "")
	return dst
}

func sanitizedRelayErrorResponse(resp *http.Response) *http.Response {
	quotaExhausted := false
	if resp.StatusCode == http.StatusTooManyRequests && resp.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		quotaExhausted = IsQuotaExhaustedMessage(string(raw))
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	msg := fmt.Sprintf("Blinded relay returned HTTP %d", resp.StatusCode)
	if quotaExhausted {
		msg += ": quota_exceeded"
	}
	body := []byte(fmt.Sprintf(`{"error":{"message":%q,"type":"relay_error"}}`, msg))
	out := *resp
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.Header = make(http.Header)
	out.Header.Set("Content-Type", "application/json")
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		out.Header.Set("Retry-After", ra)
	}
	return &out
}
