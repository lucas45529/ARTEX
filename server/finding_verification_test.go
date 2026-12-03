package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const verificationBody = "HTTP/1.1 200 OK\nuser   admin:\tx7\nend of dump"

func TestNormalizeEvidenceText(t *testing.T) {
	cases := map[string]string{
		"  a\t\tb\r\n c  ": "a b c",
		"Admin  User":      "Admin User", // case is kept
		"":                 "",
	}
	for in, want := range cases {
		if got := normalizeEvidenceText(in); got != want {
			t.Fatalf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShortQuoteCapsAtSixtyRunes(t *testing.T) {
	long := strings.Repeat("é", 100)
	if got := []rune(shortQuote(long)); len(got) != verificationNoteQuoteLen {
		t.Fatalf("shortQuote kept %d runes, want %d", len(got), verificationNoteQuoteLen)
	}
}

// verificationFixture returns a server with one finding whose traffic "a" is
// bound with the given role and whose response body is verificationBody.
func verificationFixture(t *testing.T, role string) (*Server, *db.RecordedFinding, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	s, f, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "a", []byte(verificationBody))
	if role != "" {
		base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
		w := req("POST", base, fmt.Sprintf(`{"traffic_refs":[{"traffic_id":"a","role":%q}]}`, role))
		if w.Code != 200 {
			t.Fatalf("bind: %d %s", w.Code, w.Body)
		}
	}
	return s, f, req
}

// updateReport calls update_finding_report with the node id, as the agent does.
func updateReport(t *testing.T, s *Server, nodeID int64, extra string) (string, bool) {
	t.Helper()
	in := fmt.Sprintf(`{"finding_id":%d,"report":"# report","evidence_version":null%s}`, nodeID, extra)
	res, err := s.toolUpdateFindingReport().Call(context.Background(), json.RawMessage(in), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

func storedVerification(t *testing.T, s *Server, findingID int64) (status string, poe int, note, report string) {
	t.Helper()
	if err := s.m.pg.QueryRow(`SELECT verification_status, poe_level, verification_note, report FROM findings WHERE id=$1`, findingID).
		Scan(&status, &poe, &note, &report); err != nil {
		t.Fatal(err)
	}
	return
}

func TestVerificationNoBindingPOE4Unverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":4,"evidence_quotes":["x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified - no proof traffic bound") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 4 || note != "no proof traffic bound" || report == "" {
		t.Fatalf("stored: status=%s poe=%d note=%q report=%q", status, poe, note, report)
	}
}

func TestVerificationProofPOE3MissingQuoteUnverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["secret=999"]`)
	if isErr || !strings.Contains(msg, "warning:") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.HasPrefix(note, "quote not found in bound evidence: secret=999") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

func TestVerificationProofPOE3ExactQuoteVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "verification")
	// The quote differs from the body only in whitespace runs: it must still match.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("stored: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestVerificationShortQuoteUnverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	// "x7" is present in the body but below verificationMinQuoteRunes: it must not count.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified - evidence quote too short") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || note != "evidence quote too short" {
		t.Fatalf("stored: status=%s note=%q", status, note)
	}
}

func TestVerificationOldStyleCallUnverifiedWithoutError(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, "")
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, _, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 0 || report == "" {
		t.Fatalf("stored: status=%s poe=%d report=%q", status, poe, report)
	}
}

func TestVerificationUnreadableStoreNotAssessedReportSaved(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	// Remove the blobs behind the bound snapshot: the evidence store cannot open the body.
	if err := os.RemoveAll(filepath.Join(s.m.dir, "evidence")); err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: not_assessed") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationNotAssessed || !strings.HasPrefix(note, "evidence body unreadable") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

func TestVerificationRejectsOutOfRangePOE(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":9`)
	if !isErr || !strings.Contains(msg, "invalid poe_level 9") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	if _, _, _, report := storedVerification(t, s, f.FindingID); report != "" {
		t.Fatal("report must not be written when the input is rejected")
	}
}

func TestVerificationColumnsExistWithHonestDefaults(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_name='findings' AND column_name IN ('poe_level','verification_status','verification_note')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("expected 3 verification columns, found %d", n)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 0 || note != "" {
		t.Fatalf("new row: status=%s poe=%d note=%q", status, poe, note)
	}
}

func brotliBody(t *testing.T, data []byte) []byte {
	t.Helper()
	return compressBody(t, func(w io.Writer) io.WriteCloser { return brotli.NewWriter(w) }, data)
}

func zstdBody(t *testing.T, data []byte) []byte {
	t.Helper()
	return compressBody(t, func(w io.Writer) io.WriteCloser {
		zw, err := zstd.NewWriter(w)
		if err != nil {
			t.Fatal(err)
		}
		return zw
	}, data)
}

func proofBinding(role string, snap db.TrafficEvidenceSnapshot) []db.FindingTrafficBinding {
	return []db.FindingTrafficBinding{{Role: role, Snapshot: snap}}
}

func TestVerificationDecodeBrotli(t *testing.T) {
	const head = "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Encoding: br\n"
	plain := []byte(strings.Repeat(decodeHTML, 50))
	raw := brotliBody(t, plain)
	if len(raw) >= len(plain)/2 {
		t.Fatalf("fixture is not compressed: %d in, %d out", len(plain), len(raw))
	}

	// Direct decode and uppercase header handling.
	for _, h := range []string{head, "HTTP/1.1 200 OK\r\nCONTENT-ENCODING: BR\r\n"} {
		out, truncated, err := decodeEvidenceBody(h, raw, verificationReadCap)
		if err != nil || truncated || !bytes.Equal(out, plain) {
			t.Fatalf("head %q: len=%d truncated=%v err=%v", h, len(out), truncated, err)
		}
	}

	// Empty body with br header stays empty without error.
	out, truncated, err := decodeEvidenceBody(head, nil, verificationReadCap)
	if err != nil || truncated || len(out) != 0 {
		t.Fatalf("empty br: out=%q truncated=%v err=%v", out, truncated, err)
	}

	// Limit truncation.
	const limit = 256
	out, truncated, err = decodeEvidenceBody(head, raw, limit)
	if err != nil || !truncated || len(out) != limit || !bytes.Equal(out, plain[:limit]) {
		t.Fatalf("limit br: len=%d truncated=%v err=%v", len(out), truncated, err)
	}

	// Truncated / non-brotli payload fails closed and returns no bytes.
	for _, bad := range [][]byte{raw[:len(raw)/2], raw[:len(raw)-1], []byte(decodeHTML)} {
		if out, _, err := decodeEvidenceBody(head, bad, verificationReadCap); err == nil || out != nil {
			t.Fatalf("invalid br: out=%d bytes err=%v, want error", len(out), err)
		}
	}

	// Stacked compression remains unsupported.
	if out, _, err := decodeEvidenceBody("HTTP/1.1 200 OK\nContent-Encoding: gzip, br\n", raw, verificationReadCap); err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") || out != nil {
		t.Fatalf("stacked gzip, br: out=%d err=%v", len(out), err)
	}

	// End-to-end POE verification against a Brotli-encoded response body.
	store, snap := decodeSnapshot(t, head, raw)
	status, note := assessTrafficVerification(store, proofBinding("proof", snap), 3, []string{decodeQuote})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("br verify: status=%s note=%q", status, note)
	}
}

func TestVerificationDecodeZstd(t *testing.T) {
	const head = "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Encoding: zstd\n"
	plain := []byte(strings.Repeat(decodeHTML, 50))
	raw := zstdBody(t, plain)
	if len(raw) >= len(plain)/2 {
		t.Fatalf("fixture is not compressed: %d in, %d out", len(plain), len(raw))
	}

	// Direct decode and uppercase header handling.
	for _, h := range []string{head, "HTTP/1.1 200 OK\r\nCONTENT-ENCODING: ZSTD\r\n"} {
		out, truncated, err := decodeEvidenceBody(h, raw, verificationReadCap)
		if err != nil || truncated || !bytes.Equal(out, plain) {
			t.Fatalf("head %q: len=%d truncated=%v err=%v", h, len(out), truncated, err)
		}
	}

	// Empty body with zstd header stays empty without error.
	out, truncated, err := decodeEvidenceBody(head, nil, verificationReadCap)
	if err != nil || truncated || len(out) != 0 {
		t.Fatalf("empty zstd: out=%q truncated=%v err=%v", out, truncated, err)
	}

	// Limit truncation.
	const limit = 256
	out, truncated, err = decodeEvidenceBody(head, raw, limit)
	if err != nil || !truncated || len(out) != limit || !bytes.Equal(out, plain[:limit]) {
		t.Fatalf("limit zstd: len=%d truncated=%v err=%v", len(out), truncated, err)
	}

	// Truncated / non-zstd payload fails closed and returns no bytes.
	for _, bad := range [][]byte{raw[:5], raw[:len(raw)/2], raw[:len(raw)-1], []byte(decodeHTML)} {
		if out, _, err := decodeEvidenceBody(head, bad, verificationReadCap); err == nil || out != nil {
			t.Fatalf("invalid zstd: out=%d bytes err=%v, want error", len(out), err)
		}
	}

	// Stacked compression remains unsupported.
	if out, _, err := decodeEvidenceBody("HTTP/1.1 200 OK\nContent-Encoding: br, zstd\n", raw, verificationReadCap); err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") || out != nil {
		t.Fatalf("stacked br, zstd: out=%d err=%v", len(out), err)
	}

	// End-to-end POE verification against a Zstd-encoded response body.
	store, snap := decodeSnapshot(t, head, raw)
	status, note := assessTrafficVerification(store, proofBinding("verification", snap), 4, []string{decodeQuote})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("zstd verify: status=%s note=%q", status, note)
	}
}

func TestVerificationHeaderOnlyPOE(t *testing.T) {
	redirectHead := strings.Join([]string{
		"HTTP/1.1 302 Found",
		"Location:   https://attacker.example/oauth?code=leak-991",
		"Set-Cookie:\tsid=top-secret-session; Path=/; HttpOnly",
		"Access-Control-Allow-Origin: https://evil.example",
		"X-Debug-Backend: 10.0.4.19:8080",
	}, "\r\n")

	// Empty body (typical for 302 redirects / CORS preflights): header quotes verify cleanly.
	store, emptySnap := decodeSnapshot(t, redirectHead, nil)
	headerQuotes := []string{
		"HTTP/1.1 302 Found",
		"Location: https://attacker.example/oauth?code=leak-991",
		"Set-Cookie: sid=top-secret-session; Path=/; HttpOnly",
		"Access-Control-Allow-Origin: https://evil.example",
		"X-Debug-Backend: 10.0.4.19:8080",
		"HTTP/1.1 302 Found\nLocation: https://attacker.example/oauth?code=leak-991",
	}
	for _, q := range headerQuotes {
		status, note := assessTrafficVerification(store, proofBinding("proof", emptySnap), 3, []string{q})
		if status != db.VerificationVerified || note != "" {
			t.Fatalf("quote %q: status=%s note=%q, want verified", q, status, note)
		}
	}

	// Quote absent from both RespHead and empty body must fail verification.
	status, note := assessTrafficVerification(store, proofBinding("proof", emptySnap), 3, []string{"Location: https://other.example"})
	if status != db.VerificationUnverified || !strings.HasPrefix(note, "quote not found in bound evidence:") {
		t.Fatalf("missing header quote: status=%s note=%q", status, note)
	}

	// Binary (non-text) body: header quote still verifies, while missing quote stays not_assessed.
	binaryStore, binarySnap := decodeSnapshot(t, redirectHead, []byte{0x00, 0xff, 0xfe, 0x01})
	status, note = assessTrafficVerification(binaryStore, proofBinding("proof", binarySnap), 3, []string{"X-Debug-Backend: 10.0.4.19:8080"})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("binary body with header quote: status=%s note=%q, want verified", status, note)
	}
	status, note = assessTrafficVerification(binaryStore, proofBinding("proof", binarySnap), 3, []string{"missing-quote-value"})
	if status != db.VerificationNotAssessed || note != "non-text evidence" {
		t.Fatalf("binary body with missing quote: status=%s note=%q, want not_assessed", status, note)
	}

	// Combined header quote + decoded body quote in the same verification call.
	brStore, brSnap := decodeSnapshot(t, "HTTP/1.1 200 OK\nContent-Encoding: br\nAccess-Control-Allow-Origin: https://evil.example\n", brotliBody(t, []byte(decodeHTML)))
	status, note = assessTrafficVerification(brStore, proofBinding("proof", brSnap), 3, []string{
		"Access-Control-Allow-Origin: https://evil.example",
		decodeQuote,
	})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("combined header+body quotes: status=%s note=%q", status, note)
	}
}
