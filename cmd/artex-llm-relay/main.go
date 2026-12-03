package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/privvault"
)

const (
	maxRelayReqBytes  = 32 << 20
	maxRelayRespBytes = 32 << 20
	sealedReqCT       = "application/vnd.artex-sealed+bin"
	sealedStreamCT    = "application/vnd.artex-sealed-stream+bin"
)

type RelayConfig struct {
	HMACSecretB64      string                 `json:"hmac_secret_b64"`
	StaticTokensSHA256 []string               `json:"static_tokens_sha256"`
	RelayPrivateKeyB64 string                 `json:"relay_private_key_b64"`
	Aliases            map[string]AliasConfig `json:"aliases"`
}

type AliasConfig struct {
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
	Model   string `json:"model"`
	Format  string `json:"format"`
	Proxy   string `json:"proxy"`
}

type aliasUpstream struct {
	targetURL string
	apiKey    string
	model     string
	client    *http.Client
}

type relayRuntime struct {
	hmacSecret   []byte
	staticHashes []string
	relayPriv    *ecdh.PrivateKey
	aliases      map[string]*aliasUpstream
	requireE2EE  bool
	debugLog     *log.Logger
}

func main() {
	log.SetOutput(io.Discard)
	os.Exit(run(os.Args[1:], os.Stderr))
}

func hasForbiddenSecretFlag(args []string) bool {
	for _, a := range args {
		name := a
		if strings.HasPrefix(name, "--") {
			name = name[2:]
		} else if strings.HasPrefix(name, "-") {
			name = name[1:]
		} else {
			continue
		}
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			name = name[:idx]
		}
		switch strings.ToLower(name) {
		case "passphrase", "secret", "hmac-secret", "api-key", "token":
			return true
		}
	}
	return false
}

func run(args []string, stderr io.Writer) int {
	if hasForbiddenSecretFlag(args) {
		fmt.Fprintln(stderr, "error: secrets and passphrases must not be passed as CLI flags; use -fd flags or --vault")
		return 2
	}

	fs := flag.NewFlagSet("artex-llm-relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8090", "listen address")
	configPath := fs.String("config", "", "path to plaintext JSON config")
	configFD := fs.Int("config-fd", -1, "file descriptor to read JSON config from")
	vaultPath := fs.String("vault", "", "path to encrypted artex-vault config")
	passFD := fs.Int("passphrase-fd", -1, "file descriptor to read vault passphrase from")
	hmacFD := fs.Int("hmac-secret-fd", -1, "file descriptor to read HMAC secret from")
	requireE2EE := fs.Bool("require-e2ee", false, "require X25519 sealed envelope on all completion requests")
	debugStderr := fs.Bool("debug-stderr-redact", false, "emit redacted status logs to stderr (no secrets or bodies)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments")
		return 2
	}

	rawCfg, code := loadConfigBytes(*configPath, *configFD, *vaultPath, *passFD, stderr)
	if code != 0 {
		return code
	}
	defer privvault.ZeroBytes(rawCfg)

	var hmacOverride []byte
	if *hmacFD >= 0 {
		var err error
		hmacOverride, err = readFDTrimmed(*hmacFD, 1<<20)
		if err != nil {
			fmt.Fprintf(stderr, "error reading hmac-secret-fd: %v\n", err)
			return 2
		}
	}

	var dbg *log.Logger
	if *debugStderr {
		dbg = log.New(stderr, "[artex-llm-relay] ", log.LstdFlags)
	}

	rt, err := buildRelayRuntime(rawCfg, hmacOverride, *requireE2EE, dbg)
	privvault.ZeroBytes(hmacOverride)
	if err != nil {
		fmt.Fprintf(stderr, "error loading relay config: %v\n", err)
		return 1
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newRelayHandler(rt),
		ReadHeaderTimeout: 15 * time.Second,
	}
	if dbg != nil {
		dbg.Printf("listening addr=%s aliases=%d e2ee_key=%t require_e2ee=%t", *listen, len(rt.aliases), rt.relayPriv != nil, rt.requireE2EE)
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "relay server failed: %v\n", err)
		return 1
	}
	return 0
}

func loadConfigBytes(configPath string, configFD int, vaultPath string, passFD int, stderr io.Writer) ([]byte, int) {
	sources := 0
	if strings.TrimSpace(configPath) != "" {
		sources++
	}
	if configFD >= 0 {
		sources++
	}
	if strings.TrimSpace(vaultPath) != "" {
		sources++
	}
	if sources != 1 {
		fmt.Fprintln(stderr, "error: specify exactly one of --config, --config-fd, or --vault")
		return nil, 2
	}

	if strings.TrimSpace(vaultPath) != "" {
		if passFD < 0 {
			fmt.Fprintln(stderr, "error: --passphrase-fd is required with --vault")
			return nil, 2
		}
		pass, err := readFDTrimmed(passFD, 1<<20)
		if err != nil {
			fmt.Fprintf(stderr, "error reading passphrase-fd: %v\n", err)
			return nil, 2
		}
		defer privvault.ZeroBytes(pass)

		blob, err := os.ReadFile(vaultPath)
		if err != nil {
			fmt.Fprintf(stderr, "error reading vault: %v\n", err)
			return nil, 1
		}
		plain, err := privvault.OpenVault(pass, blob)
		if err != nil {
			fmt.Fprintf(stderr, "error decrypting vault: %v\n", err)
			return nil, 1
		}
		return plain, 0
	}

	if configFD >= 0 {
		raw, err := readFDBytes(configFD, 16<<20)
		if err != nil {
			fmt.Fprintf(stderr, "error reading config-fd: %v\n", err)
			return nil, 2
		}
		return raw, 0
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "error reading config: %v\n", err)
		return nil, 1
	}
	return raw, 0
}

func readFDBytes(fd int, limit int64) ([]byte, error) {
	if fd < 0 {
		return nil, errors.New("invalid file descriptor")
	}
	f := os.NewFile(uintptr(fd), "fd")
	if f == nil {
		return nil, errors.New("unusable file descriptor")
	}
	if fd > 2 {
		defer f.Close()
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func readFDTrimmed(fd int, limit int64) ([]byte, error) {
	raw, err := readFDBytes(fd, limit)
	if err != nil {
		privvault.ZeroBytes(raw)
		return nil, err
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	privvault.ZeroBytes(raw)
	if len(out) == 0 {
		return nil, errors.New("empty secret")
	}
	return out, nil
}

func buildRelayRuntime(rawCfg, hmacOverride []byte, requireE2EE bool, dbg *log.Logger) (*relayRuntime, error) {
	var cfg RelayConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, fmt.Errorf("invalid config json: %w", err)
	}
	defer func() {
		cfg.HMACSecretB64 = ""
		cfg.RelayPrivateKeyB64 = ""
		for k, a := range cfg.Aliases {
			a.APIKey = ""
			cfg.Aliases[k] = a
		}
	}()

	rt := &relayRuntime{
		aliases:     make(map[string]*aliasUpstream, len(cfg.Aliases)),
		requireE2EE: requireE2EE,
		debugLog:    dbg,
	}

	if len(hmacOverride) > 0 {
		rt.hmacSecret = bytes.Clone(hmacOverride)
	} else if s := strings.TrimSpace(cfg.HMACSecretB64); s != "" {
		dec, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("invalid hmac_secret_b64: %w", err)
		}
		rt.hmacSecret = dec
	}

	for _, h := range cfg.StaticTokensSHA256 {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) != 64 {
			return nil, errors.New("invalid sha256 token hash length")
		}
		if _, err := hex.DecodeString(h); err != nil {
			return nil, errors.New("invalid sha256 token hash hex")
		}
		rt.staticHashes = append(rt.staticHashes, h)
	}

	if len(rt.hmacSecret) == 0 && len(rt.staticHashes) == 0 {
		return nil, errors.New("config must configure hmac secret or static_tokens_sha256")
	}

	if k := strings.TrimSpace(cfg.RelayPrivateKeyB64); k != "" {
		priv, err := privvault.ParsePrivateKey(k)
		if err != nil {
			return nil, err
		}
		rt.relayPriv = priv
	}
	if rt.requireE2EE && rt.relayPriv == nil {
		return nil, errors.New("--require-e2ee requires relay_private_key_b64")
	}

	if len(cfg.Aliases) == 0 {
		return nil, errors.New("config must define at least one alias")
	}
	for alias, ac := range cfg.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" {
			return nil, errors.New("empty alias name in config")
		}
		if strings.TrimSpace(ac.BaseURL) == "" || strings.TrimSpace(ac.Model) == "" {
			return nil, fmt.Errorf("alias %q requires base_url and model", alias)
		}
		switch strings.TrimSpace(ac.Format) {
		case "", "openai", "anthropic", "openai-responses":
		default:
			return nil, fmt.Errorf("alias %q has unsupported format %q", alias, ac.Format)
		}
		client, err := buildUpstreamClient(ac.Proxy)
		if err != nil {
			return nil, fmt.Errorf("alias %q proxy: %w", alias, err)
		}
		targetURL := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(ac.BaseURL), "/"), "/chat/completions"), "/") + "/chat/completions"
		u, err := url.Parse(targetURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("alias %q has invalid base_url", alias)
		}
		rt.aliases[alias] = &aliasUpstream{
			targetURL: targetURL,
			apiKey:    strings.TrimSpace(ac.APIKey),
			model:     strings.TrimSpace(ac.Model),
			client:    client,
		}
	}
	return rt, nil
}

func buildUpstreamClient(proxyRaw string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	proxyRaw = strings.TrimSpace(proxyRaw)
	if proxyRaw == "" {
		tr.Proxy = nil
	} else {
		pu, err := url.Parse(proxyRaw)
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q", pu.Scheme)
		}
		if pu.Host == "" {
			return nil, errors.New("proxy missing host")
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func newRelayHandler(rt *relayRuntime) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", rt.handleHealth)
	mux.HandleFunc("/v1/chat/completions", rt.handleCompletions)
	mux.HandleFunc("/chat/completions", rt.handleCompletions)
	return mux
}

func (rt *relayRuntime) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rt.writeNeutralError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error")
		return
	}
	scrubResponseHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (rt *relayRuntime) handleCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rt.writeNeutralError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error")
		return
	}

	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusUnauthorized)
		rt.writeNeutralError(w, http.StatusUnauthorized, "unauthorized", "auth_error")
		return
	}

	isStatic, isHMAC := rt.precheckToken(token)
	if !isStatic && !isHMAC {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusUnauthorized)
		rt.writeNeutralError(w, http.StatusUnauthorized, "unauthorized", "auth_error")
		return
	}

	envHeader := strings.TrimSpace(r.Header.Get("X-Artex-Envelope"))
	ctMedia, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	isSealed := strings.EqualFold(envHeader, "v1") || strings.EqualFold(ctMedia, sealedReqCT)
	if envHeader != "" && !strings.EqualFold(envHeader, "v1") {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "unsupported envelope version", "invalid_request_error")
		return
	}
	if rt.requireE2EE && !isSealed {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "encrypted envelope required", "invalid_request_error")
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRelayReqBytes+1))
	if err != nil || len(rawBody) > maxRelayReqBytes {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "invalid request body", "invalid_request_error")
		return
	}

	var respKey []byte
	plainBody := rawBody
	if isSealed {
		if rt.relayPriv == nil {
			rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
			rt.writeNeutralError(w, http.StatusBadRequest, "relay encryption key not configured", "invalid_request_error")
			return
		}
		ephPubB64 := strings.TrimSpace(r.Header.Get("X-Artex-Ephemeral-Key"))
		if ephPubB64 == "" {
			rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
			rt.writeNeutralError(w, http.StatusBadRequest, "missing ephemeral key", "invalid_request_error")
			return
		}
		plainBody, respKey, err = privvault.OpenRequest(rt.relayPriv, ephPubB64, "/v1/chat/completions", rawBody)
		if err != nil && r.URL.Path == "/chat/completions" {
			plainBody, respKey, err = privvault.OpenRequest(rt.relayPriv, ephPubB64, "/chat/completions", rawBody)
		}
		if err != nil {
			rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
			rt.writeNeutralError(w, http.StatusBadRequest, "invalid sealed request", "invalid_request_error")
			return
		}
		defer privvault.ZeroBytes(respKey)
		defer privvault.ZeroBytes(plainBody)
	}

	var bodyMap map[string]json.RawMessage
	if err := json.Unmarshal(plainBody, &bodyMap); err != nil || bodyMap == nil {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "invalid JSON body", "invalid_request_error")
		return
	}

	var alias string
	if rawModel, exists := bodyMap["model"]; exists {
		_ = json.Unmarshal(rawModel, &alias)
	}
	alias = strings.TrimSpace(alias)
	if alias == "" {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "missing model alias", "invalid_request_error")
		return
	}

	if !isStatic {
		if err := privvault.VerifyToken(rt.hmacSecret, token, alias, time.Now()); err != nil {
			rt.logReq(r.Method, r.URL.Path, "", http.StatusUnauthorized)
			rt.writeNeutralError(w, http.StatusUnauthorized, "unauthorized", "auth_error")
			return
		}
	}

	upstream, ok := rt.aliases[alias]
	if !ok {
		rt.logReq(r.Method, r.URL.Path, "", http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "unknown model alias", "invalid_request_error")
		return
	}

	modelJSON, err := json.Marshal(upstream.model)
	if err != nil {
		rt.logReq(r.Method, r.URL.Path, alias, http.StatusInternalServerError)
		rt.writeNeutralError(w, http.StatusInternalServerError, "upstream relay request failed", "relay_error")
		return
	}
	bodyMap["model"] = modelJSON
	var wantStream bool
	if rawStream, exists := bodyMap["stream"]; exists {
		_ = json.Unmarshal(rawStream, &wantStream)
	}
	upBody, err := json.Marshal(bodyMap)
	if err != nil {
		rt.logReq(r.Method, r.URL.Path, alias, http.StatusBadRequest)
		rt.writeNeutralError(w, http.StatusBadRequest, "invalid JSON body", "invalid_request_error")
		return
	}
	defer privvault.ZeroBytes(upBody)

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream.targetURL, bytes.NewReader(upBody))
	if err != nil {
		rt.logReq(r.Method, r.URL.Path, alias, http.StatusBadGateway)
		rt.writeNeutralError(w, http.StatusBadGateway, "upstream relay request failed", "relay_error")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if wantStream {
		upReq.Header.Set("Accept", "text/event-stream")
	} else {
		upReq.Header.Set("Accept", "application/json")
	}
	if upstream.apiKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+upstream.apiKey)
	}
	upReq.Header.Set("User-Agent", "")

	upResp, err := upstream.client.Do(upReq)
	if err != nil {
		rt.logReq(r.Method, r.URL.Path, alias, http.StatusBadGateway)
		rt.writeNeutralError(w, http.StatusBadGateway, "upstream relay request failed", "relay_error")
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(upResp.Body, 1<<20))
		status := upResp.StatusCode
		if status < 200 || (status >= 300 && status < 400) || status >= 500 {
			status = http.StatusBadGateway
		}
		rt.logReq(r.Method, r.URL.Path, alias, status)
		rt.writeNeutralError(w, status, "upstream relay request failed", "relay_error")
		return
	}

	upMedia, _, _ := mime.ParseMediaType(upResp.Header.Get("Content-Type"))
	isSSE := strings.EqualFold(upMedia, "text/event-stream")
	innerCT := "application/json"
	if isSSE {
		innerCT = "text/event-stream"
	}
	streamID := newStreamID()

	scrubResponseHeaders(w)
	var outWriter io.Writer = w
	var sw *privvault.SealedStreamWriter
	if respKey != nil {
		w.Header().Set("Content-Type", sealedStreamCT)
		w.Header().Set("X-Artex-Inner-Content-Type", innerCT)
		w.WriteHeader(upResp.StatusCode)
		sw = privvault.NewSealedStreamWriter(w, respKey)
		outWriter = sw
	} else {
		w.Header().Set("Content-Type", innerCT)
		w.WriteHeader(upResp.StatusCode)
	}

	streamOK := true
	if isSSE {
		streamOK = rt.streamScrubbedSSE(outWriter, w, sw, upResp.Body, alias, streamID)
	} else {
		rt.writeScrubbedJSON(outWriter, sw, upResp.Body, alias, streamID)
	}
	if sw != nil && streamOK {
		_ = sw.Close()
	} else if sw == nil {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	rt.logReq(r.Method, r.URL.Path, alias, upResp.StatusCode)
}

func (rt *relayRuntime) writeScrubbedJSON(out io.Writer, sw *privvault.SealedStreamWriter, body io.Reader, alias, streamID string) {
	raw, err := io.ReadAll(io.LimitReader(body, maxRelayRespBytes))
	if err != nil {
		_, _ = out.Write([]byte(`{"error":{"message":"upstream relay request failed","type":"relay_error"}}`))
		return
	}
	scrubbed, ok := scrubJSONPayload(raw, alias, streamID)
	if !ok {
		_, _ = out.Write([]byte(`{"error":{"message":"upstream relay request failed","type":"relay_error"}}`))
		return
	}
	_, _ = out.Write(scrubbed)
	if sw != nil {
		sw.Flush()
	}
}

func (rt *relayRuntime) streamScrubbedSSE(out io.Writer, w http.ResponseWriter, sw *privvault.SealedStreamWriter, body io.Reader, alias, streamID string) bool {
	br := bufio.NewReaderSize(io.LimitReader(body, maxRelayRespBytes), 32*1024)
	flush := func() {
		if sw != nil {
			sw.Flush()
		} else if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimRight(string(line), "\r\n")
			if trimmed == "" {
				if _, wErr := out.Write([]byte("\n")); wErr != nil {
					return false
				}
				flush()
			} else if strings.HasPrefix(trimmed, "data:") {
				payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
				if payload == "[DONE]" {
					if _, wErr := out.Write([]byte("data: [DONE]\n")); wErr != nil {
						return false
					}
				} else if payload != "" {
					if scrubbed, ok := scrubJSONPayload([]byte(payload), alias, streamID); ok {
						if _, wErr := out.Write(append(append([]byte("data: "), scrubbed...), '\n')); wErr != nil {
							return false
						}
					}
				}
				flush()
			}
			// Drop SSE comments (e.g. provider heartbeat/processing comments) and metadata lines.
		}
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
	}
}

func scrubJSONPayload(raw []byte, alias, streamID string) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	if _, hasErr := obj["error"]; hasErr {
		obj["error"] = json.RawMessage(`{"message":"upstream relay request failed","type":"relay_error"}`)
	}
	if _, hasID := obj["id"]; hasID {
		idJSON, _ := json.Marshal(streamID)
		obj["id"] = idJSON
	}
	if _, hasModel := obj["model"]; hasModel {
		modelJSON, _ := json.Marshal(alias)
		obj["model"] = modelJSON
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (rt *relayRuntime) precheckToken(token string) (isStatic bool, isHMAC bool) {
	sum := sha256.Sum256([]byte(token))
	gotHex := hex.EncodeToString(sum[:])
	for _, wantHex := range rt.staticHashes {
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) == 1 {
			isStatic = true
		}
	}
	if isStatic {
		return true, false
	}
	if len(rt.hmacSecret) > 0 {
		if err := privvault.VerifyToken(rt.hmacSecret, token, "", time.Now()); err == nil {
			return false, true
		}
	}
	return false, false
}

func bearerToken(authz string) (string, bool) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(authz), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" {
		return "", false
	}
	return tok, true
}

func scrubResponseHeaders(w http.ResponseWriter) {
	w.Header()["Date"] = nil
	w.Header().Set("Cache-Control", "no-store")
}

func (rt *relayRuntime) writeNeutralError(w http.ResponseWriter, status int, msg, errType string) {
	scrubResponseHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"message": msg,
			"type":    errType,
		},
	})
}

func (rt *relayRuntime) logReq(method, path, alias string, status int) {
	if rt.debugLog == nil {
		return
	}
	rt.debugLog.Printf("method=%s path=%s alias=%s status=%d", method, path, alias, status)
}

func newStreamID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "cmpl-" + hex.EncodeToString(b[:])
}
