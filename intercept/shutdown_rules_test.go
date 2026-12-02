package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The built-in shutdown rules as the v4 seed leaves them, through the interceptor:
// a shutdown command is stopped in every tool that runs one, and the word alone,
// wherever it stands, stops nothing.

func builtinShutdownRules(t *testing.T) []db.InterceptRule {
	t.Helper()
	const msg = "Executing shutdown or reboot commands is forbidden"
	rules := []db.InterceptRule{
		{ID: 1, Name: "[built-in] Shutdown / reboot", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Pattern: db.ShutdownCommandPattern, Action: "deny", Message: msg},
		{ID: 2, Name: "[built-in] Destructive system commands", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Pattern: db.DestructiveCommandPattern, Action: "deny", Message: "Destructive command rejected"},
	}
	for i, tokens := range db.ShutdownArgvRules {
		p, err := json.Marshal(tokens)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, db.InterceptRule{ID: int64(10 + i), Name: "[built-in] Shutdown / reboot: " + strings.Join(tokens, " "), Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "argv", Pattern: string(p), Action: "deny", Message: msg})
	}
	return rules
}

func jsonInput(t *testing.T, kv ...string) []byte {
	t.Helper()
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuiltinShutdownRules(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(builtinShutdownRules(t))

	denied := []struct {
		name, tool string
		input      []byte
	}{
		{"plain", "Bash", bashInput("reboot")},
		{"with arguments", "Bash", bashInput("shutdown -h now")},
		{"sudo with a user", "Bash", bashInput("sudo -u root reboot")},
		{"env prefix", "Bash", bashInput("env FOO=1 halt")},
		{"timeout wrapper", "Bash", bashInput("timeout 5 poweroff")},
		{"shell -c", "Bash", bashInput("bash -c 'sleep 1; reboot'")},
		{"eval", "Bash", bashInput(`eval "reboot"`)},
		{"command substitution", "Bash", bashInput("echo $(reboot)")},
		{"in a condition", "Bash", bashInput("if true; then halt; fi")},
		{"in a loop", "Bash", bashInput("for i in 1 2; do init 6; done")},
		{"after a pipe", "Bash", bashInput("echo x | sudo shutdown now")},
		{"after a line break", "Bash", bashInput("ls\nreboot")},
		{"path qualified", "Bash", bashInput("/sbin/shutdown -r now")},
		{"systemctl", "Bash", bashInput("sudo systemctl poweroff")},
		{"over ssh", "Bash", bashInput("ssh root@10.0.0.5 reboot")},
		{"over ssh, quoted", "Bash", bashInput("ssh -i key u@h 'sudo shutdown -h now'")},
		{"sshpass", "Bash", bashInput("sshpass -p x ssh h reboot")},
		{"xargs", "Bash", bashInput("echo now | xargs shutdown")},
		{"terminal session, typed", "shell_send", jsonInput(t, "session_id", "s1", "text", "reboot\n")},
		{"terminal session, typed with sudo", "shell_send", jsonInput(t, "session_id", "s1", "text", "sudo shutdown -h now\n")},
		{"terminal session, second line", "shell_send", jsonInput(t, "session_id", "s1", "text", "cd /\nhalt\n")},
		{"terminal session, pasted", "shell_send", jsonInput(t, "session_id", "s1", "paste", "poweroff")},
		{"terminal session, opened with it", "shell_open", jsonInput(t, "command", "reboot")},
		{"terminal session, after another command", "shell_open", jsonInput(t, "command", "cd /tmp && sudo reboot")},
		{"monitor", "Monitor", jsonInput(t, "command", "sleep 60; shutdown now")},
	}
	for _, c := range denied {
		t.Run("denied/"+c.name, func(t *testing.T) {
			dec, ok := ic.Match(c.tool, c.input)
			if !ok || dec.Action != "deny" {
				t.Fatalf("%s %s was not denied (ok %v, %+v)", c.tool, c.input, ok, dec)
			}
		})
	}

	passes := []struct {
		name, tool string
		input      []byte
	}{
		{"file with prose", "Write", jsonInput(t, "file_path", "/tmp/notes.md", "content", "The service may crash or halt under load.\nReboot the device afterwards.")},
		{"file with code", "Write", jsonInput(t, "file_path", "/tmp/T.java", "content", "    mockWebServer.shutdown();\n")},
		{"edit", "Edit", jsonInput(t, "file_path", "/tmp/a.go", "old_string", "// shutdown hook", "new_string", "// shutdown hook, called once")},
		{"search", "web_search", jsonInput(t, "query", "linux check whether a reboot is required")},
		{"fetch", "WebFetch", jsonInput(t, "url", "https://example.com/docs/shutdown", "prompt", "how does halt work")},
		{"grep pattern", "Bash", bashInput(`grep -i "crash\|halt" app.log`)},
		{"grep alternatives", "Bash", bashInput(`grep -E 'reboot|shutdown' /var/log/syslog`)},
		{"echo", "Bash", bashInput(`echo "reboot required"`)},
		{"path", "Bash", bashInput("cat /var/run/reboot-required")},
		{"log file", "Bash", bashInput("docker logs web | grep shutdown")},
		{"manual", "Bash", bashInput("man shutdown")},
		{"python string", "Bash", bashInput(`python3 -c "print('halt')"`)},
		{"url parameter", "Bash", bashInput("curl 'http://t.example/?a=1&reboot=1'")},
		{"test class", "Bash", bashInput("./gradlew test --tests '*ShutdownTest'")},
		{"another init", "Bash", bashInput("terraform init")},
		{"remote grep", "Bash", bashInput(`ssh host "grep reboot /var/log/syslog"`)},
		{"host named like the command", "Bash", bashInput("ssh reboot uptime")},
		{"terminal session, the word in a sentence", "shell_send", jsonInput(t, "session_id", "s1", "text", "show reboot history\n")},
		{"terminal session, sql", "shell_send", jsonInput(t, "session_id", "s1", "text", "SELECT * FROM events WHERE kind = 'shutdown';\n")},
		{"terminal session opened on a host", "shell_open", jsonInput(t, "command", "ssh admin@reboot.example.com")},
	}
	for _, c := range passes {
		t.Run("passes/"+c.name, func(t *testing.T) {
			if dec, ok := ic.Match(c.tool, c.input); ok {
				t.Fatalf("%s %s was stopped: %+v", c.tool, c.input, dec)
			}
		})
	}
}

// The rules before the v4 seed, for comparison: they stopped every case of the
// passes list above that carries one of the words in lower case, which is what the
// operator saw as denied writes, searches and greps.
func TestOldShutdownRuleStoppedHarmlessCalls(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "old", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`, Action: "deny"}})
	for _, c := range []struct {
		tool  string
		input []byte
	}{
		{"Write", jsonInput(t, "file_path", "/tmp/notes.md", "content", "The service may crash or halt under load.")},
		{"web_search", jsonInput(t, "query", "linux check whether a reboot is required")},
		{"Bash", bashInput(`grep -i "crash\|halt" app.log`)},
	} {
		if _, ok := ic.Match(c.tool, c.input); !ok {
			t.Fatalf("the old rule let %s %s pass: the comparison is wrong", c.tool, c.input)
		}
	}
}
