package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestGoalsDefaultTmplMultiVulnAndSingleFlagGuidance(t *testing.T) {
	for _, required := range []string{
		"find vulnerabilities",
		"security assessment",
		"pentest",
		"Auth / Session",
		"Access Control / IDOR",
		"Injection",
		"Client-Side / XSS",
		"Sensitive Data / Files / Config",
		"Single named deliverable / CTF flag",
		"output **1** goal",
		"What is NOT a goal",
	} {
		if !strings.Contains(goalsDefaultTmpl, required) {
			t.Fatalf("goalsDefaultTmpl missing %q", required)
		}
	}
}

func TestDecomposeGoalsMultiVulnSystemPromptAndPersistence(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			toolCallTurn("call_goals_multi", "set_goals", `{
				"goals": [
					{"text": "Assess authentication and session management on https://app.example.test", "vulnclass": "auth"},
					{"text": "Assess access control and IDOR/BOLA across user and admin endpoints", "vulnclass": "idor"},
					{"text": "Assess server-side injection (SQLi, SSTI, command injection, SSRF)", "vulnclass": "injection"},
					{"text": "Assess client-side XSS, CSRF, and CORS flaws", "vulnclass": "xss"},
					{"text": "Identify sensitive data exposure, leaked secrets, and misconfigurations", "vulnclass": "exposure"}
				]
			}`),
			{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			},
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Find vulnerabilities on https://app.example.test", "Full web security assessment", nil, ts, 0, nil)
	if err != nil {
		t.Fatalf("DecomposeGoals failed: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("expected 5 decomposed OWASP goals, got %d: %+v", len(got), got)
	}
	if len(prov.reqs) < 1 || len(prov.reqs[0].System) == 0 {
		t.Fatalf("expected LLM request with system prompt, got %+v", prov.reqs)
	}
	sys := strings.Join(prov.reqs[0].System, "\n")
	if !strings.Contains(sys, "OWASP / attack-surface goals") || !strings.Contains(sys, "Single named deliverable / CTF flag") {
		t.Fatalf("decomposer system prompt missing multi-vuln / single-flag contract:\n%s", sys)
	}

	// Single-target CTF flag keeps 1 goal.
	tsSingle := guardTaskStore(t)
	provSingle := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			toolCallTurn("call_goals_flag", "set_goals", `{"goals":[{"text":"Capture the flag at /flag.txt on https://ctf.example.test"}]}`),
			{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			},
		},
	}
	gotSingle, err := DecomposeGoals(t.Context(), provSingle, t.TempDir(), "Capture the flag on https://ctf.example.test", "", nil, tsSingle, 0, nil)
	if err != nil {
		t.Fatalf("single-flag DecomposeGoals failed: %v", err)
	}
	if len(gotSingle) != 1 {
		t.Fatalf("expected 1 goal for single-flag CTF task, got %d", len(gotSingle))
	}
}
