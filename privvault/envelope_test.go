package privvault

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"
)

func TestEnvelopeRequestRoundTripAndAADBinding(t *testing.T) {
	privB64, pubB64, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	relayPriv, err := ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}
	relayPub, err := ParsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte(`{"model":"alias-a","messages":[{"role":"user","content":"hi"}]}`)
	sealed, ephPubB64, clientRespKey, err := SealRequest(relayPub, "/v1/chat/completions", msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("alias-a")) {
		t.Fatal("sealed request leaked model alias")
	}

	opened, relayRespKey, err := OpenRequest(relayPriv, ephPubB64, "/v1/chat/completions", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, msg) {
		t.Fatalf("opened = %q, want %q", opened, msg)
	}
	if !bytes.Equal(clientRespKey, relayRespKey) {
		t.Fatal("derived response keys do not match")
	}

	// Wrong path AAD must fail.
	if _, _, err := OpenRequest(relayPriv, ephPubB64, "/v1/other", sealed); err == nil {
		t.Fatal("expected wrong path AAD to fail")
	}
	// Tampered ciphertext must fail.
	bad := bytes.Clone(sealed)
	bad[len(bad)-1] ^= 0xff
	if _, _, err := OpenRequest(relayPriv, ephPubB64, "/v1/chat/completions", bad); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}
	// Wrong key must fail.
	otherPrivB64, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, _ := ParsePrivateKey(otherPrivB64)
	if _, _, err := OpenRequest(otherPriv, ephPubB64, "/v1/chat/completions", sealed); err == nil {
		t.Fatal("expected wrong relay private key to fail")
	}
}

func TestSealedStreamMultiChunkAndIntegrityFailures(t *testing.T) {
	_, pubB64, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	_, _, respKey, err := SealRequest(pub, "/v1/chat/completions", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}

	var wire bytes.Buffer
	sw := NewSealedStreamWriter(&wire, respKey)
	events := []string{
		"data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\n\n",
		"data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n",
		strings.Repeat("X", streamChunkMax+123),
		"data: [DONE]\n\n",
	}
	for _, ev := range events {
		if _, err := sw.Write([]byte(ev)); err != nil {
			t.Fatal(err)
		}
	}
	// Writing empty slice must be a safe no-op.
	if n, err := sw.Write(nil); err != nil || n != 0 {
		t.Fatalf("empty write = (%d, %v), want (0, nil)", n, err)
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(wire.Bytes()), respKey))
	if err != nil {
		t.Fatalf("ReadAll sealed stream: %v", err)
	}
	want := strings.Join(events, "")
	if string(got) != want {
		t.Fatalf("stream mismatch: got %d bytes, want %d", len(got), len(want))
	}

	// Missing EOF sentinel (truncated right before the final EOF frame).
	// Count frames: events[0] (1), events[1] (1), events[2] (2), events[3] (1), EOF (1).
	raw := wire.Bytes()
	var frameOffsets []int
	off := 0
	for off < len(raw) {
		frameOffsets = append(frameOffsets, off)
		bodyLen := int(binary.BigEndian.Uint32(raw[off : off+4]))
		off += 4 + 24 + bodyLen
	}
	if len(frameOffsets) != 6 {
		t.Fatalf("expected 6 frames, got %d", len(frameOffsets))
	}
	withoutEOF := raw[:frameOffsets[5]]
	if _, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(withoutEOF), respKey)); err == nil {
		t.Fatal("expected missing EOF sentinel to fail")
	}

	// Reorder frame 0 and frame 1.
	f0 := raw[frameOffsets[0]:frameOffsets[1]]
	f1 := raw[frameOffsets[1]:frameOffsets[2]]
	reordered := append(append([]byte{}, f1...), f0...)
	reordered = append(reordered, raw[frameOffsets[2]:]...)
	if _, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(reordered), respKey)); err == nil {
		t.Fatal("expected reordered frames to fail authentication")
	}

	// Truncate mid-frame.
	if _, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(raw[:len(raw)-5]), respKey)); err == nil {
		t.Fatal("expected mid-frame truncation to fail")
	}

	// Bitflip inside payload.
	tampered := bytes.Clone(raw)
	tampered[frameOffsets[1]+30] ^= 0x40
	if _, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(tampered), respKey)); err == nil {
		t.Fatal("expected bitflip in frame to fail")
	}

	// Wrong key.
	wrongKey := bytes.Repeat([]byte{0x42}, 32)
	if _, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(raw), wrongKey)); err == nil {
		t.Fatal("expected wrong key to fail")
	}

	// Empty underlying stream (no EOF sentinel) must not return nil error.
	if _, err := io.ReadAll(NewSealedStreamReader(bytes.NewReader(nil), respKey)); err == nil {
		t.Fatal("expected empty stream without EOF sentinel to error")
	}
}

func TestHMACBearerTokens(t *testing.T) {
	secret := []byte("super-secret-hmac-key-32-bytes!!")
	now := time.Now()

	tok, err := MintToken(secret, "fast-model", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "artexr1.") {
		t.Fatalf("unexpected token prefix: %q", tok)
	}
	if err := VerifyToken(secret, tok, "fast-model", now); err != nil {
		t.Fatalf("VerifyToken exact alias: %v", err)
	}
	if err := VerifyToken(secret, tok, "", now); err != nil {
		t.Fatalf("VerifyToken empty alias pre-check: %v", err)
	}
	if err := VerifyToken(secret, tok, "other-model", now); err == nil {
		t.Fatal("expected wrong alias to be rejected")
	}
	if err := VerifyToken(secret, tok, "fast-model", now.Add(2*time.Hour)); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
	if err := VerifyToken([]byte("wrong-secret"), tok, "fast-model", now); err == nil {
		t.Fatal("expected wrong secret to be rejected")
	}

	wild, err := MintToken(secret, "*", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyToken(secret, wild, "any-alias", now); err != nil {
		t.Fatalf("VerifyToken wildcard alias: %v", err)
	}

	tampered := tok[:len(tok)-1] + "A"
	if tampered == tok {
		tampered = tok[:len(tok)-1] + "B"
	}
	if err := VerifyToken(secret, tampered, "fast-model", now); err == nil {
		t.Fatal("expected tampered token signature to be rejected")
	}
}
