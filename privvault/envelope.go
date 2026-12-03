package privvault

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	hkdfInfo           = "artex-blinded-relay-v1"
	streamChunkMax     = 64 * 1024
	maxSealedFrameBody = 4<<20 + chacha20poly1305.Overhead
	tokenPrefix        = "artexr1"
)

// GenerateKeypair returns a fresh X25519 private/public keypair encoded as
// standard base64 strings.
func GenerateKeypair() (privB64, pubB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("privvault: generate x25519 key: %w", err)
	}
	privRaw := priv.Bytes()
	defer ZeroBytes(privRaw)
	return base64.StdEncoding.EncodeToString(privRaw), base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ParsePublicKey decodes a base64-encoded 32-byte X25519 public key.
func ParsePublicKey(b64 string) (*ecdh.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("privvault: invalid public key encoding: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("privvault: invalid x25519 public key: %w", err)
	}
	return pub, nil
}

// ParsePrivateKey decodes a base64-encoded 32-byte X25519 private key.
func ParsePrivateKey(b64 string) (*ecdh.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("privvault: invalid private key encoding: %w", err)
	}
	defer ZeroBytes(raw)
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("privvault: invalid x25519 private key: %w", err)
	}
	return priv, nil
}

func deriveSessionKeys(priv *ecdh.PrivateKey, peerPub *ecdh.PublicKey, ephPubRaw, relayPubRaw []byte) (reqKey, respKey []byte, err error) {
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("privvault: x25519 ecdh: %w", err)
	}
	defer ZeroBytes(shared)

	salt := make([]byte, 0, len(ephPubRaw)+len(relayPubRaw))
	salt = append(salt, ephPubRaw...)
	salt = append(salt, relayPubRaw...)

	r := hkdf.New(sha256.New, shared, salt, []byte(hkdfInfo))
	reqKey = make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, reqKey); err != nil {
		ZeroBytes(reqKey)
		return nil, nil, fmt.Errorf("privvault: hkdf req key: %w", err)
	}
	respKey = make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, respKey); err != nil {
		ZeroBytes(reqKey)
		ZeroBytes(respKey)
		return nil, nil, fmt.Errorf("privvault: hkdf resp key: %w", err)
	}
	return reqKey, respKey, nil
}

// SealRequest encrypts plaintext for relayPub bound to path using an ephemeral
// X25519 keypair, returning nonce||ciphertext, base64(ephPub), and the 32B respKey.
func SealRequest(relayPub *ecdh.PublicKey, path string, plaintext []byte) (sealed []byte, ephPubB64 string, respKey []byte, err error) {
	if relayPub == nil {
		return nil, "", nil, errors.New("privvault: nil relay public key")
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", nil, fmt.Errorf("privvault: generate ephemeral key: %w", err)
	}
	ephPubRaw := ephPriv.PublicKey().Bytes()
	reqKey, respKey, err := deriveSessionKeys(ephPriv, relayPub, ephPubRaw, relayPub.Bytes())
	if err != nil {
		return nil, "", nil, err
	}
	defer ZeroBytes(reqKey)

	aead, err := chacha20poly1305.NewX(reqKey)
	if err != nil {
		ZeroBytes(respKey)
		return nil, "", nil, fmt.Errorf("privvault: cipher init: %w", err)
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		ZeroBytes(respKey)
		return nil, "", nil, fmt.Errorf("privvault: nonce entropy: %w", err)
	}

	aad := []byte("req:v1:" + path)
	out := make([]byte, chacha20poly1305.NonceSizeX, chacha20poly1305.NonceSizeX+len(plaintext)+aead.Overhead())
	copy(out[:chacha20poly1305.NonceSizeX], nonce)
	out = aead.Seal(out, nonce, plaintext, aad)
	return out, base64.StdEncoding.EncodeToString(ephPubRaw), respKey, nil
}

// OpenRequest unseals a request encrypted by SealRequest and returns the
// plaintext and the derived 32B response encryption key.
func OpenRequest(relayPriv *ecdh.PrivateKey, ephPubB64 string, path string, sealed []byte) (plaintext []byte, respKey []byte, err error) {
	if relayPriv == nil {
		return nil, nil, errors.New("privvault: nil relay private key")
	}
	if len(sealed) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, nil, errors.New("privvault: sealed request truncated")
	}
	ephPub, err := ParsePublicKey(ephPubB64)
	if err != nil {
		return nil, nil, err
	}
	reqKey, respKey, err := deriveSessionKeys(relayPriv, ephPub, ephPub.Bytes(), relayPriv.PublicKey().Bytes())
	if err != nil {
		return nil, nil, err
	}
	defer ZeroBytes(reqKey)

	aead, err := chacha20poly1305.NewX(reqKey)
	if err != nil {
		ZeroBytes(respKey)
		return nil, nil, fmt.Errorf("privvault: cipher init: %w", err)
	}

	nonce := sealed[:chacha20poly1305.NonceSizeX]
	ct := sealed[chacha20poly1305.NonceSizeX:]
	aad := []byte("req:v1:" + path)
	plaintext, err = aead.Open(nil, nonce, ct, aad)
	if err != nil {
		ZeroBytes(respKey)
		return nil, nil, errors.New("privvault: request envelope authentication failed")
	}
	return plaintext, respKey, nil
}

// SealedStreamWriter encrypts written bytes chunk-by-chunk into authenticated
// XChaCha20-Poly1305 frames and emits an authenticated EOF sentinel on Close.
type SealedStreamWriter struct {
	mu      sync.Mutex
	w       io.Writer
	aead    cipher.AEAD
	seq     uint64
	closed  bool
	initErr error
}

// NewSealedStreamWriter wraps w using the 32-byte respKey.
func NewSealedStreamWriter(w io.Writer, respKey []byte) *SealedStreamWriter {
	sw := &SealedStreamWriter{w: w}
	if w == nil {
		sw.initErr = errors.New("privvault: nil stream writer")
		return sw
	}
	aead, err := chacha20poly1305.NewX(respKey)
	if err != nil {
		sw.initErr = fmt.Errorf("privvault: stream cipher init: %w", err)
		return sw
	}
	sw.aead = aead
	return sw
}

// Write encrypts p in chunks of at most 64 KiB and flushes w when supported.
func (w *SealedStreamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.initErr != nil {
		return 0, w.initErr
	}
	if w.closed {
		return 0, errors.New("privvault: write on closed sealed stream")
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > streamChunkMax {
			n = streamChunkMax
		}
		chunk := p[:n]
		p = p[n:]

		aad := []byte(fmt.Sprintf("resp:v1:%d", w.seq))
		if err := w.writeFrame(chunk, aad); err != nil {
			return written, err
		}
		w.seq++
		written += n
	}
	if f, ok := w.w.(http.Flusher); ok {
		f.Flush()
	}
	return written, nil
}

// Flush flushes the underlying writer if it implements http.Flusher.
func (w *SealedStreamWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if f, ok := w.w.(http.Flusher); ok {
		f.Flush()
	}
}

// Close emits the authenticated EOF sentinel frame and flushes if supported.
func (w *SealedStreamWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}
	w.closed = true
	if w.initErr != nil {
		return w.initErr
	}
	aad := []byte(fmt.Sprintf("eof:v1:%d", w.seq))
	if err := w.writeFrame(nil, aad); err != nil {
		return err
	}
	w.seq++
	if f, ok := w.w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}

func (w *SealedStreamWriter) writeFrame(plaintext, aad []byte) error {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("privvault: stream nonce entropy: %w", err)
	}
	bodyLen := len(plaintext) + w.aead.Overhead()
	frame := make([]byte, 4+chacha20poly1305.NonceSizeX, 4+chacha20poly1305.NonceSizeX+bodyLen)
	binary.BigEndian.PutUint32(frame[:4], uint32(bodyLen))
	copy(frame[4:4+chacha20poly1305.NonceSizeX], nonce)
	frame = w.aead.Seal(frame, nonce, plaintext, aad)
	_, err := w.w.Write(frame)
	return err
}

type sealedStreamReader struct {
	r       io.Reader
	aead    cipher.AEAD
	seq     uint64
	buf     []byte
	eof     bool
	err     error
	initErr error
}

// NewSealedStreamReader wraps r and authenticates every chunk and the final EOF
// sentinel frame before returning io.EOF.
func NewSealedStreamReader(r io.Reader, respKey []byte) io.Reader {
	sr := &sealedStreamReader{r: r}
	if r == nil {
		sr.initErr = errors.New("privvault: nil stream reader")
		return sr
	}
	aead, err := chacha20poly1305.NewX(respKey)
	if err != nil {
		sr.initErr = fmt.Errorf("privvault: stream cipher init: %w", err)
		return sr
	}
	sr.aead = aead
	return sr
}

func (r *sealedStreamReader) Read(p []byte) (int, error) {
	if r.initErr != nil {
		return 0, r.initErr
	}
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.eof {
		return 0, io.EOF
	}

	var hdr [4]byte
	if _, err := io.ReadFull(r.r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			r.err = errors.New("privvault: truncated sealed stream (missing EOF sentinel)")
			return 0, r.err
		}
		r.err = err
		return 0, err
	}

	bodyLen := binary.BigEndian.Uint32(hdr[:])
	if int(bodyLen) < r.aead.Overhead() || bodyLen > maxSealedFrameBody {
		r.err = errors.New("privvault: invalid sealed stream frame length")
		return 0, r.err
	}

	frame := make([]byte, chacha20poly1305.NonceSizeX+int(bodyLen))
	if _, err := io.ReadFull(r.r, frame); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			r.err = errors.New("privvault: truncated sealed stream frame")
			return 0, r.err
		}
		r.err = err
		return 0, err
	}

	nonce := frame[:chacha20poly1305.NonceSizeX]
	ct := frame[chacha20poly1305.NonceSizeX:]

	if int(bodyLen) == r.aead.Overhead() {
		eofAAD := []byte(fmt.Sprintf("eof:v1:%d", r.seq))
		if _, err := r.aead.Open(nil, nonce, ct, eofAAD); err != nil {
			r.err = errors.New("privvault: sealed stream EOF authentication failed")
			return 0, r.err
		}
		r.seq++
		r.eof = true
		return 0, io.EOF
	}

	chunkAAD := []byte(fmt.Sprintf("resp:v1:%d", r.seq))
	pt, err := r.aead.Open(nil, nonce, ct, chunkAAD)
	if err != nil {
		r.err = errors.New("privvault: sealed stream frame authentication failed")
		return 0, r.err
	}
	r.seq++
	n := copy(p, pt)
	if n < len(pt) {
		r.buf = pt[n:]
	}
	return n, nil
}

type tokenPayload struct {
	Alias string `json:"a"`
	Exp   int64  `json:"exp"`
	JTI   string `json:"jti"`
}

// MintToken issues an ephemeral HMAC-SHA256 bearer token bound to alias with
// lifetime ttl: artexr1.<payload_b64url>.<sig_b64url>.
func MintToken(secret []byte, alias string, ttl time.Duration) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("privvault: empty HMAC secret")
	}
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return "", errors.New("privvault: empty token alias")
	}
	if ttl <= 0 {
		return "", errors.New("privvault: token ttl must be positive")
	}

	jtiBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, jtiBytes); err != nil {
		return "", fmt.Errorf("privvault: jti entropy: %w", err)
	}

	payloadJSON, err := json.Marshal(tokenPayload{
		Alias: alias,
		Exp:   time.Now().Add(ttl).Unix(),
		JTI:   hex.EncodeToString(jtiBytes),
	})
	if err != nil {
		return "", err
	}

	signingInput := tokenPrefix + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sigB64, nil
}

// VerifyToken checks the HMAC-SHA256 signature, expiration against now, and
// optional alias binding (if alias != "", requires payload.Alias == alias or "*").
func VerifyToken(secret []byte, token, alias string, now time.Time) error {
	if len(secret) == 0 {
		return errors.New("privvault: empty HMAC secret")
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != tokenPrefix {
		return errors.New("privvault: malformed token")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("privvault: malformed token signature")
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		return errors.New("privvault: invalid token signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("privvault: malformed token payload")
	}
	var payload tokenPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return errors.New("privvault: invalid token payload json")
	}
	if payload.Alias == "" || payload.JTI == "" {
		return errors.New("privvault: incomplete token payload")
	}
	if payload.Exp <= now.Unix() {
		return errors.New("privvault: token expired")
	}
	if alias != "" && payload.Alias != alias && payload.Alias != "*" {
		return errors.New("privvault: token alias mismatch")
	}
	return nil
}
