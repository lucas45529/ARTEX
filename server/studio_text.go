package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

const (
	studioTextBodyLimit     = 16 << 20
	studioTextMessageLimit  = 8 << 20
	studioTextTurnLimit     = 256
	studioTextResponseLimit = 2 << 20
	studioTextTimeout       = 3 * time.Minute
	studioTextEndpointEnv   = "ARTEX_STUDIO_TEXT_BASE_URL"
	studioTextKeyDigestEnv  = "ARTEX_STUDIO_TEXT_KEY_SHA256"
	studioReporterPrompt    = "Draft a factual report from the text supplied in this conversation. Preserve the source facts, distinguish uncertainties, and use the user's requested language. Do not invent findings or claim to have verified them."
)

type studioTextMessage struct {
	Role llm.Role `json:"role"`
	Text string   `json:"text"`
}

type studioTextInput struct {
	ProfileID     int64               `json:"profile_id"`
	ExpectedModel *string             `json:"expected_model,omitempty"`
	TextRole      json.RawMessage     `json:"text_role,omitempty"`
	Messages      []studioTextMessage `json:"messages"`
}

func studioTextModel(model string) bool {
	switch model {
	case "deepseek-studio", "deepseek-studio-turbo", "deepseek-studio-1m", "mimo-studio", "mimo-studio-1m":
		return true
	default:
		return false
	}
}

func studioTextDefersTitle(model, agentKey string) bool {
	if model == "mimo-studio" || model == "mimo-studio-1m" {
		return agentKey == "auto"
	}
	return studioTextModel(model)
}

type studioTextPin struct {
	base   string
	digest []byte
}

func newStudioTextPin(base, encodedDigest string) studioTextPin {
	digest, err := hex.DecodeString(strings.TrimSpace(encodedDigest))
	if err != nil || len(digest) != sha256.Size {
		digest = nil
	}
	return studioTextPin{base: base, digest: digest}
}

func (pin studioTextPin) acceptsKey(key string) bool {
	key = strings.TrimSpace(key)
	if key == "" || len(pin.digest) != sha256.Size {
		return false
	}
	actual := sha256.Sum256([]byte(key))
	return subtle.ConstantTimeCompare(pin.digest, actual[:]) == 1
}

// Capture the operator's pin when building the authenticated router.
func (s *Server) registerStudioTextRoutes(mux *http.ServeMux) {
	pin := newStudioTextPin(s.studioTextBase(os.Getenv(studioTextEndpointEnv)), os.Getenv(studioTextKeyDigestEnv))
	mux.HandleFunc("POST /api/studio-text", func(w http.ResponseWriter, r *http.Request) {
		s.studioText(w, r, pin)
	})
	mux.HandleFunc("GET /api/studio-text/profiles", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		pg := s.pg(w)
		if pg == nil {
			return
		}
		rows, err := pg.ListProfiles()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Studio profile store unavailable")
			return
		}
		options, err := s.studioTextProfileList(pin, rows, pg.ProfileByID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Studio profile store unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"profiles": options})
	})
}

// Equal origins include the effective port and the full API path. URL options
// and ambiguous path spellings cannot alter the destination of the saved key.
func (s *Server) studioTextBase(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || !s.allowLoopbackModels || ip == nil || !ip.IsLoopback() {
			return ""
		}
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." || strings.Contains(part, "\\") {
			return ""
		}
	}
	port, ok := urlEffectivePort(u)
	if !ok {
		return ""
	}
	u.Host = net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(port))
	u.Path = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/chat/completions"), "/")
	return u.String()
}

func (s *Server) studioTextEligible(base string, p *db.LLMProfile) bool {
	return base != "" && p != nil && p.Format == "openai" && studioTextModel(p.Model) && strings.TrimSpace(p.Proxy) == "" && s.studioTextBase(p.BaseURL) == base
}

type studioTextProfileOption struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Model  string `json:"model"`
	Format string `json:"format"`
}

func isLoopbackEndpointURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(u.Hostname(), "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) studioTextProfileList(pin studioTextPin, rows []*db.LLMProfile, lookup func(int64) (*db.LLMProfile, error)) ([]studioTextProfileOption, error) {
	out := make([]studioTextProfileOption, 0, len(rows))
	if len(pin.digest) != sha256.Size {
		return out, nil
	}
	if isStrictPrivateEgress() && !isLoopbackEndpointURL(pin.base) {
		return out, nil
	}
	for _, row := range rows {
		if !s.studioTextEligible(pin.base, row) {
			continue
		}
		// Load credentials only for matching Studio candidates, and recheck the
		// complete row in case a profile has changed since the initial listing.
		p, err := lookup(row.ID)
		if err != nil {
			return nil, err
		}
		if s.studioTextEligible(pin.base, p) && pin.acceptsKey(p.APIKey) {
			out = append(out, studioTextProfileOption{ID: strconv.FormatInt(p.ID, 10), Name: p.Name, Model: p.Model, Format: p.Format})
		}
	}
	return out, nil
}

// Carry only the upstream status and a public message through the protocol adapter.
type studioTextUpstreamError struct {
	code    int
	message string
}

func (e *studioTextUpstreamError) Error() string { return e.message }

func studioTextHTTPError(status int) *studioTextUpstreamError {
	switch status {
	case http.StatusServiceUnavailable:
		return &studioTextUpstreamError{http.StatusServiceUnavailable, "Der Studio-Dienst ist beschäftigt oder vorübergehend nicht verfügbar (HTTP 503). Bitte versuche es später erneut."}
	case http.StatusTooManyRequests:
		return &studioTextUpstreamError{http.StatusTooManyRequests, "Der Studio-Dienst erhält zu viele Anfragen (HTTP 429). Bitte versuche es später erneut."}
	case http.StatusUnauthorized:
		// A downstream 401 would incorrectly invalidate the user's ARTEX login.
		return &studioTextUpstreamError{http.StatusBadGateway, "Der Studio-Dienst hat den Zugangsschlüssel des gewählten Profils abgelehnt (HTTP 401)."}
	case http.StatusForbidden:
		return &studioTextUpstreamError{http.StatusBadGateway, "Der Studio-Dienst hat dem gewählten Profil den Zugriff verweigert (HTTP 403)."}
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return &studioTextUpstreamError{http.StatusGatewayTimeout, "Der Studio-Dienst meldet eine Zeitüberschreitung (HTTP " + strconv.Itoa(status) + ")."}
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return &studioTextUpstreamError{status, "Der Studio-Dienst hat die Textanfrage abgelehnt (HTTP " + strconv.Itoa(status) + ")."}
	default:
		return &studioTextUpstreamError{http.StatusBadGateway, "Der Studio-Dienst meldet einen Fehler (HTTP " + strconv.Itoa(status) + ")."}
	}
}

type studioTextTransport struct{ base http.RoundTripper }

func (t studioTextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			return nil, &studioTextUpstreamError{http.StatusGatewayTimeout, "Die Verbindung zum Studio-Dienst hat das Zeitlimit überschritten."}
		}
		return nil, &studioTextUpstreamError{http.StatusBadGateway, "Beim Verbinden mit dem Studio-Dienst oder beim Übertragen der Anfrage ist ein Netzwerkfehler aufgetreten."}
	}
	if resp.StatusCode >= http.StatusBadRequest {
		// Error bodies may contain private input or credentials. Do not read them.
		resp.Body.Close()
		return nil, studioTextHTTPError(resp.StatusCode)
	}
	if resp.ContentLength > studioTextResponseLimit {
		resp.Body.Close()
		return nil, errors.New("Studio response too large")
	}
	// This also bounds chunked and compressed response bodies before the adapter
	// reads them. MaxBytesReader returns an error rather than a truncated success.
	resp.Body = http.MaxBytesReader(nil, resp.Body, studioTextResponseLimit)
	return resp, nil
}

func (s *Server) studioText(w http.ResponseWriter, r *http.Request, pin studioTextPin) {
	s.serveStudioText(w, r, pin, func(id int64) (*db.LLMProfile, error) {
		if s.m == nil || s.m.pg == nil {
			return nil, errors.New("profile store unavailable")
		}
		return s.m.pg.ProfileByID(id)
	})
}

func (s *Server) serveStudioText(w http.ResponseWriter, r *http.Request, pin studioTextPin, lookup func(int64) (*db.LLMProfile, error)) {
	w.Header().Set("Cache-Control", "no-store")
	var in studioTextInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, studioTextBodyLimit))
	dec.DisallowUnknownFields()
	err := dec.Decode(&in)
	if err == nil {
		err = dec.Decode(new(json.RawMessage))
		if err == nil {
			err = errors.New("unexpected second JSON value")
		} else if errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Studio text request exceeds 16 MiB")
		} else {
			writeErr(w, http.StatusBadRequest, "Invalid Studio text request")
		}
		return
	}
	if in.ProfileID <= 0 || len(in.Messages) == 0 || len(in.Messages) > studioTextTurnLimit || in.Messages[len(in.Messages)-1].Role != llm.RoleUser {
		writeErr(w, http.StatusBadRequest, "Select a Studio profile and send 1 to 256 messages ending in a user message")
		return
	}
	var system []string
	if in.TextRole != nil {
		var role string
		if err := json.Unmarshal(in.TextRole, &role); err != nil || role != "reporter" {
			writeErr(w, http.StatusBadRequest, "Unsupported Studio text role")
			return
		}
		system = []string{studioReporterPrompt}
	}
	messages := make([]llm.Message, 0, len(in.Messages))
	for _, m := range in.Messages {
		if (m.Role != llm.RoleUser && m.Role != llm.RoleAssistant) || strings.TrimSpace(m.Text) == "" || len(m.Text) > studioTextMessageLimit {
			writeErr(w, http.StatusBadRequest, "Each message needs a user or assistant role and text of at most 8 MiB")
			return
		}
		messages = append(messages, llm.Message{Role: m.Role, Content: []llm.ContentBlock{llm.TextBlock(m.Text)}})
	}
	p, err := lookup(in.ProfileID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Studio profile store unavailable")
		return
	}
	if p == nil {
		writeErr(w, http.StatusNotFound, "Selected Studio profile no longer exists")
		return
	}
	if in.ExpectedModel != nil && *in.ExpectedModel != p.Model {
		writeErr(w, http.StatusConflict, "The selected profile model changed. Select the model again.")
		return
	}
	if !s.studioTextEligible(pin.base, p) || !pin.acceptsKey(p.APIKey) {
		writeErr(w, http.StatusBadRequest, "Select an OpenAI-compatible profile with the configured Studio endpoint and credential")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), studioTextTimeout)
	defer cancel()
	strictEgress := isStrictPrivateEgress()
	if strictEgress && !isLoopbackEndpointURL(pin.base) {
		writeErr(w, http.StatusForbidden, "Remote Studio text endpoints are disabled in private / strict Tor mode")
		return
	}
	guard := newModelURLGuard(s)
	_, err = guard.validateURLWithOptions(ctx, pin.base, "Studio endpoint", strictEgress)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "The selected profile needs an explicit, permitted Studio endpoint")
		return
	}

	// Use the protocol adapter directly. Nothing here loads an agent, session,
	// recorder, task, or tool registry. Redirects and automatic retries are disabled.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	baseDial := (&net.Dialer{Timeout: 10 * time.Second, Control: guard.blockDial}).DialContext
	dialCtx := baseDial
	if strictEgress {
		dialCtx = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, _, splitErr := net.SplitHostPort(addr); splitErr != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
				return nil, &modelURLRefusalError{msg: fmt.Sprintf("studio text: non-loopback direct dial to %s refused in strict private mode", addr)}
			}
			return baseDial(ctx, network, addr)
		}
	}
	transport.DialContext = dialCtx
	defer transport.CloseIdleConnections()
	prov, err := llm.NewProvider(llm.Config{
		Format: llm.FormatOpenAI, Model: p.Model, BaseURL: pin.base, APIKey: strings.TrimSpace(p.APIKey),
		MaxRetries: -1, EmptyResponseRetries: -1, MaxTokensField: p.MaxTokensField,
		HTTPClient: &http.Client{
			Transport:     studioTextTransport{base: transport},
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("Studio redirect refused") },
		},
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "The selected Studio profile is invalid")
		return
	}
	maxTokens := p.MaxTokens
	if maxTokens <= 0 || maxTokens > 4096 {
		maxTokens = 4096
	}
	reply, stop, _, err := prov.Complete(ctx, llm.CompletionRequest{Messages: messages, System: system, MaxTokens: maxTokens})
	if err != nil {
		var upstream *studioTextUpstreamError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			writeErr(w, http.StatusGatewayTimeout, "The Studio endpoint timed out")
		case ctx.Err() != nil:
			writeErr(w, http.StatusRequestTimeout, "Studio text request canceled")
		case errors.As(err, &upstream):
			writeErr(w, upstream.code, upstream.message)
		default:
			writeErr(w, http.StatusBadGateway, "Der Studio-Dienst hat keine verwertbare Antwort geliefert.")
		}
		return
	}
	text := reply.Text()
	if len(reply.ToolUses()) > 0 || stop == "tool_use" || stop == "tool_calls" || stop == "function_call" || strings.TrimSpace(text) == "" || len(text) > studioTextMessageLimit {
		writeErr(w, http.StatusBadGateway, "The Studio endpoint did not return a plain text reply")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"text": text, "model": p.Model, "profile_id": in.ProfileID})
}
