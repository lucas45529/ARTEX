package tool

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const defaultMaxOutput = 30000

func maxOut(tc *ToolContext) int {
	if tc != nil && tc.MaxOutputChars > 0 {
		return tc.MaxOutputChars
	}
	return defaultMaxOutput
}

// MaxOutput reports the output cap in effect for tc: its MaxOutputChars, or
// the 30000 default when that is unset.
func MaxOutput(tc *ToolContext) int { return maxOut(tc) }

var spillSeq atomic.Int64

// captureNoticeSlack bounds the notice Capture appends after its head (spill
// pointer with an absolute path, or truncation note). Used to tell a genuine
// bounded result from a longer output that only contains a marker string.
const captureNoticeSlack = 4096

// Capture bounds a tool's textual output for the model. When the output exceeds
// the limit (ToolContext.MaxOutputChars, default 30000) and the host configured
// an OutputDir, the FULL output is written to a file there and a head+tail
// preview + a pointer to that file is returned — so the model can read slices
// on demand (grep/sed) instead of losing the overflow. Without an OutputDir it
// falls back to a head+tail truncation (the overflow is discarded). Tools that
// produce potentially large output should return Capture(tc, output) rather than
// the raw string.
//
// The pointer is always an ABSOLUTE path: a relative one only resolves from the
// working directory it was computed against, and the reader is often somewhere
// else — a later command after a `cd`, a resumed session with a different
// WorkingDir, or an out-of-band tool (grep/sed) the model runs itself. Heads and
// tails cut by Capture and truncate() are aligned to UTF-8 rune boundaries, so
// a bounded result never carries a half-encoded character.
func Capture(tc *ToolContext, s string) string {
	max := maxOut(tc)
	if len(s) <= max {
		return s
	}
	if tc != nil && tc.OutputDir != "" {
		if path, err := spillOutput(tc.OutputDir, s); err == nil {
			lines := strings.Count(s, "\n") + 1
			half := max / 2
			return cutHead(s, half) + fmt.Sprintf(
				"\n\n... <persisted-output>[Output too large: full %d bytes / %d lines. Full output saved to  %s </persisted-output> ...\n\n",
				len(s), lines, path) + cutTail(s, half)
		}
	}
	return truncate(s, max)
}

// alreadyCaptured reports whether s already carries a marker Capture leaves
// behind — a spill pointer or a head+tail truncation notice. It is how a global
// post-tool net recognises output a tool already ran through Capture itself.
//
// A false negative (legitimate text that happens to contain a marker) only means
// the guard fails to re-cap already-large output; it never corrupts. The markers
// are distinctive enough that this is vanishingly rare.
func alreadyCaptured(s string) bool {
	return strings.Contains(s, "<persisted-output>") ||
		strings.Contains(s, "characters truncated]") ||
		strings.Contains(s, "[Read truncated to fit the output limit")
}

// CaptureOnce is Capture with an idempotency guard: output a tool already ran
// through Capture (so it carries a spill pointer or truncation notice) is
// returned unchanged. This lets a single post-tool net cap every tool's output
// without re-truncating or re-spilling what built-in / MCP / custom tools
// already handled themselves. Output within the limit is a no-op either way,
// since Capture returns it unchanged.
func CaptureOnce(tc *ToolContext, s string) string {
	// A genuine Capture result is bounded (max + a short notice). A longer output
	// that merely contains a marker string is raw tool output and must be capped.
	if alreadyCaptured(s) && len(s) <= maxOut(tc)+captureNoticeSlack {
		return s
	}
	return Capture(tc, s)
}

// captureFile bounds a tool's output stored on disk without loading large files
// into memory. When the file fits within MaxOutput(tc), it returns the complete
// content unchanged. Otherwise it reads only half bytes from the head and half
// bytes from the tail directly from disk; if tc.OutputDir is set, it also
// streams the full file to a spill file (output-*.txt) there first.
func captureFile(tc *ToolContext, srcPath string) string {
	if srcPath == "" {
		return ""
	}
	fi, err := os.Stat(srcPath)
	if err != nil {
		return ""
	}
	max := maxOut(tc)
	size := fi.Size()
	if size <= int64(max) {
		b, err := os.ReadFile(srcPath)
		if err != nil {
			return ""
		}
		return string(b)
	}

	f, err := os.Open(srcPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	half := max / 2
	var head, tail string
	if half > 0 {
		hbuf := make([]byte, half)
		if n, _ := io.ReadFull(f, hbuf); n > 0 {
			hbuf = hbuf[:n]
			head = string(hbuf[:runeSafeLen(hbuf, len(hbuf))])
		}
		tailOff := size - int64(half)
		if tailOff < 0 {
			tailOff = 0
		}
		if _, err := f.Seek(tailOff, io.SeekStart); err == nil {
			tbuf := make([]byte, half)
			if n, _ := io.ReadFull(f, tbuf); n > 0 {
				tbuf = tbuf[:n]
				tail = string(tbuf[runeSafeStart(tbuf):])
			}
		}
	}

	if tc != nil && tc.OutputDir != "" {
		if path, copiedSize, lines, err := spillFile(tc.OutputDir, srcPath); err == nil {
			return head + fmt.Sprintf(
				"\n\n... <persisted-output>[Output too large: full %d bytes / %d lines. Full output saved to  %s </persisted-output> ...\n\n",
				copiedSize, lines, path) + tail
		}
	}
	return head + fmt.Sprintf("\n\n... [%d characters truncated] ...\n\n", size-int64(max)) + tail
}

func spillFile(dir, srcPath string) (string, int64, int, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", 0, 0, err
	}
	defer src.Close()

	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", 0, 0, err
	}
	// Spilled output can hold secrets (env dumps, tokens in logs): owner-only.
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", 0, 0, err
	}
	name := fmt.Sprintf("output-%d-%d.txt", time.Now().Unix(), spillSeq.Add(1))
	dstPath := filepath.Join(abs, name)
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, 0, err
	}

	buf := make([]byte, 32*1024)
	var total int64
	newlines := 0
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			newlines += bytes.Count(chunk, []byte{'\n'})
			total += int64(n)
			if _, werr := dst.Write(chunk); werr != nil {
				_ = dst.Close()
				_ = os.Remove(dstPath)
				return "", 0, 0, werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = dst.Close()
			_ = os.Remove(dstPath)
			return "", 0, 0, rerr
		}
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return "", 0, 0, err
	}
	return dstPath, total, newlines + 1, nil
}

func spillOutput(dir, s string) (string, error) {
	// Resolve the directory first: the returned pointer is what the model will
	// read, so it must not depend on anyone's current working directory.
	//
	// A failure here is reported rather than papered over with the relative
	// path. filepath.Abs only fails when dir is relative and os.Getwd fails —
	// i.e. the process's cwd has been deleted, which is precisely when a
	// relative pointer is most useless. Capture's caller falls back to
	// truncate(), which hands the model bounded output instead of a path it
	// cannot resolve.
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	// Spilled output can hold secrets (env dumps, tokens in logs): owner-only.
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("output-%d-%d.txt", time.Now().Unix(), spillSeq.Add(1))
	path := filepath.Join(abs, name)
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// resolvePath joins a relative path against the working directory.
func resolvePath(tc *ToolContext, p string) string {
	if filepath.IsAbs(p) || tc == nil || tc.WorkingDir == "" {
		return p
	}
	return filepath.Join(tc.WorkingDir, p)
}

// truncate trims s to max bytes, keeping head and tail. Both cuts are aligned to
// rune boundaries (see cutHead/cutTail): slicing bytes blindly can split a
// multi-byte character, and the mojibake then travels into the model's context
// (and into transcripts) as invalid UTF-8.
func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	half := max / 2
	return cutHead(s, half) + fmt.Sprintf("\n\n... [%d characters truncated] ...\n\n", len(s)-max) + cutTail(s, half)
}

// byteSeq is string or []byte: both index to a byte, so the rune-boundary
// primitives below serve either without converting (and allocating) between them.
type byteSeq interface{ string | []byte }

// runeSafeLen returns the largest n <= max with b[:n] ending on a rune boundary.
func runeSafeLen[T byteSeq](b T, max int) int {
	if max <= 0 {
		return 0
	}
	if len(b) <= max {
		return len(b)
	}
	for max > 0 && !utf8.RuneStart(b[max]) {
		max--
	}
	return max
}

// runeSafeStart returns the smallest n with b[n:] starting on a rune boundary,
// i.e. the number of leading UTF-8 continuation bytes to drop. Use it when the
// length is already right and only the boundary is in question — after slicing a
// ring buffer, or seeking a file to an arbitrary byte offset.
func runeSafeStart[T byteSeq](b T) int {
	i := 0
	for i < len(b) && !utf8.RuneStart(b[i]) {
		i++
	}
	return i
}

// cutHead returns the longest prefix of s that is at most max bytes AND ends on a
// rune boundary. max<len(s) is assumed (callers check the length first).
func cutHead(s string, max int) string { return s[:runeSafeLen(s, max)] }

// cutTail returns the longest suffix of s that is at most max bytes AND starts on
// a rune boundary.
func cutTail(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	s = s[len(s)-max:]
	return s[runeSafeStart(s):]
}
