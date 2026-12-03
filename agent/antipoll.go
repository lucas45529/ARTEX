package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// ErrPollLoopDetected is returned when a worker repeats identical read-only
// polls interleaved with sleep/Sleep instead of escalating via ask_operator.
var ErrPollLoopDetected = errors.New("polling loop detected: repeated identical read-only polls with sleep; stop polling and use ask_operator to request a fresh instance")

const pollLoopRepeatThreshold = 3

var (
	bashSleepRe        = regexp.MustCompile(`(?i)(?:(?:^|[;&|\s"'(])sleep\s+[0-9]+(?:\.[0-9]+)?[smhd]?|\btime\.sleep\s*\(|\basyncio\.sleep\s*\(|\bsettimeout\s*\(|\bthread\.sleep\s*\()`)
	bashOnlySleepRe    = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+(?:\.[0-9]+)?[smhd]?(?:\s*[;&|]+\s*)?)+\s*$`)
	bashNonSleepWorkRe = regexp.MustCompile(`(?i)https?://|\b(?:curl|wget|fetch|urllib|requests|httpx|aiohttp|axios|http\.client|urlopen|socket|subprocess|popen|open|read|cat|head|tail|grep|rg|awk|sed|jq|ls|ps|pgrep|ss|lsof|nc|ncat|ssh|psql|mysql|sqlite3|kubectl|gh|git)\b|\bfs\.`)
	bashMutateHintRe   = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe   = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)
)

// pollIgnoredMetadataTools lists benign read/status metadata tools that may be
// interleaved during polling without resetting an active poll loop streak.
var pollIgnoredMetadataTools = map[string]bool{
	"lease_status":  true,
	"task_brief":    true,
	"list_findings": true,
	"list_facts":    true,
	"list_goals":    true,
}

func hasTopLevelShellChain(cmd string) bool {
	var inSingle, inDouble, escaped bool
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if c == ';' || c == '|' || c == '\n' {
			return true
		}
		if c == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
			return true
		}
	}
	return false
}

func isSleepOnlyBash(cmd string) bool {
	if bashOnlySleepRe.MatchString(cmd) {
		return true
	}
	if !bashSleepRe.MatchString(cmd) {
		return false
	}
	if hasTopLevelShellChain(cmd) {
		return false
	}
	return !bashNonSleepWorkRe.MatchString(cmd)
}

type pollLoopDetector struct {
	pending      map[string]string // toolUseID -> canonical read-only poll signature
	lastSig      string
	lastRespHash string
	sawSleep     bool
	repeats      int
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{pending: map[string]string{}}
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	if toolName == "ExecuteExtraTool" {
		var wrap struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal([]byte(inputJSON), &wrap) == nil {
			if inner := strings.TrimSpace(wrap.ToolName); inner != "" && inner != "ExecuteExtraTool" {
				toolName = inner
				if len(wrap.Params) > 0 {
					inputJSON = string(wrap.Params)
				} else {
					inputJSON = "{}"
				}
			}
		}
	}
	if strings.EqualFold(toolName, "sleep") {
		d.sawSleep = true
		return
	}
	if toolName == "Bash" {
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		cmd := strings.TrimSpace(in.Command)
		if bashSleepRe.MatchString(cmd) {
			d.sawSleep = true
			if isSleepOnlyBash(cmd) {
				return
			}
		}
		if cmd == "" || bashMutateHintRe.MatchString(cmd) {
			d.reset()
			return
		}
		d.pending[toolUseID] = "Bash:" + strings.Join(strings.Fields(cmd), " ")
		return
	}
	if toolName == "WebFetch" {
		var in struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" {
			d.reset()
			return
		}
		d.pending[toolUseID] = "WebFetch:" + strings.TrimSpace(in.URL)
		return
	}
	if pollIgnoredMetadataTools[toolName] {
		return
	}
	// Other tools (e.g. ask_operator, record_fact) reset polling streak unless pure read.
	d.reset()
}

func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok {
		return false
	}
	normOut := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	errPrefix := "0\n"
	if isError {
		errPrefix = "1\n"
	}
	h := sha256.Sum256([]byte(errPrefix + normOut))
	respHash := hex.EncodeToString(h[:])
	if sig == d.lastSig && respHash == d.lastRespHash {
		if d.sawSleep {
			d.repeats++
			d.sawSleep = false
			if d.repeats >= pollLoopRepeatThreshold {
				return true
			}
		}
		return false
	}
	d.lastSig = sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.sawSleep = false
	return false
}

func (d *pollLoopDetector) reset() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.sawSleep = false
}
