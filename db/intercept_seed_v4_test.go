package db

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// toolInput renders a tool input the way the interceptor receives it.
func toolInput(t *testing.T, kv ...string) string {
	t.Helper()
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestShutdownCommandPattern(t *testing.T) {
	re := regexp.MustCompile(ShutdownCommandPattern)
	old := regexp.MustCompile(shutdownRuleOldPattern)

	hit := []string{
		toolInput(t, "command", "reboot"),
		toolInput(t, "command", "shutdown -h now"),
		toolInput(t, "command", "halt"),
		toolInput(t, "command", "poweroff"),
		toolInput(t, "command", "init 0"),
		toolInput(t, "command", "init 6"),
		toolInput(t, "command", "  reboot  "),
		toolInput(t, "command", "reboot;"),
		toolInput(t, "command", "sudo reboot"),
		toolInput(t, "command", "sudo -n shutdown -r now"),
		toolInput(t, "command", "doas reboot"),
		toolInput(t, "command", "nohup reboot"),
		toolInput(t, "command", "exec reboot"),
		toolInput(t, "command", "sudo nohup reboot"),
		toolInput(t, "command", "/sbin/reboot"),
		toolInput(t, "command", "sudo /usr/sbin/shutdown now"),
		toolInput(t, "command", "/usr/bin/sudo /sbin/halt"),
		toolInput(t, "command", "systemctl reboot"),
		toolInput(t, "command", "sudo systemctl --force poweroff"),
		toolInput(t, "command", "ls; reboot"),
		toolInput(t, "command", "ls;reboot"),
		toolInput(t, "command", "ls && reboot"),
		toolInput(t, "command", "ls || halt"),
		toolInput(t, "command", "sleep 5 & reboot"),
		toolInput(t, "command", "ls\r\n  sudo reboot\n"),
		toolInput(t, "command", "echo \"a\" 'b'; reboot"),
		toolInput(t, "command", "(cd /tmp; reboot)"),
		toolInput(t, "text", "reboot\n"),
		toolInput(t, "text", "sudo shutdown now\r"),
		toolInput(t, "paste", "halt"),
		toolInput(t, "session_id", "s1", "text", "poweroff"),
		// & as the model writes it, and as an encoder that escapes it writes it.
		`{"command":"ls && reboot"}`,
		`{"command":"sleep 5 & reboot"}`,
		`{"command":"ls \u0026\u0026 reboot"}`,
		`{"command":"reboot&"}`,
		`{"Command":"reboot"}`,
		`{ "command" : "reboot" }`,
		`{"TEXT":"halt"}`,
		`{"description":"restart","command":"reboot"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("a shutdown command passed: %s", s)
		}
		if !old.MatchString(s) {
			t.Errorf("the old pattern did not stop this either, the case proves nothing: %s", s)
		}
	}

	// The old pattern read the raw JSON, where a line break or a tab before the word
	// is the letter n or t: these commands passed it.
	for _, s := range []string{
		toolInput(t, "command", "ls\nreboot"),
		toolInput(t, "command", "\treboot"),
		toolInput(t, "command", "init\t6"),
		toolInput(t, "text", "ls\nhalt\n"),
	} {
		if !re.MatchString(s) {
			t.Errorf("a shutdown command passed: %s", s)
		}
		if old.MatchString(s) {
			t.Errorf("the old pattern stopped this already: %s", s)
		}
	}
	// Neither pattern takes these for a command; for the new one that rests on the
	// field being walked in JSON units (an escaped backslash is not a line break).
	for _, s := range []string{
		toolInput(t, "command", `printf 'a\nreboot'`),
		toolInput(t, "command", "init 5"),
		toolInput(t, "command", "ls; init 60"),
		toolInput(t, "command", "telinit 6x"),
		toolInput(t, "command", "reboot_check --dry-run"),
		toolInput(t, "command", "curl 'http://t.example/?a=1&reboot=1'"),
	} {
		if re.MatchString(s) {
			t.Errorf("stopped although nothing is shut down: %s", s)
		}
	}

	// Everything here was stopped by the old pattern. None of it shuts anything down.
	miss := []string{
		// Other tools: a file being written, an edit, a search.
		toolInput(t, "file_path", "/tmp/notes.md", "content", "The service may crash or halt under load."),
		toolInput(t, "file_path", "/tmp/T.java", "content", "    mockWebServer.shutdown();\n"),
		toolInput(t, "file_path", "/tmp/r.sh", "content", "#!/bin/sh\n  reboot\n"),
		toolInput(t, "file_path", "/tmp/a.go", "old_string", "// shutdown hook", "new_string", "// shutdown hook, called once"),
		toolInput(t, "query", "linux check whether a reboot is required"),
		toolInput(t, "url", "https://example.com/docs/shutdown", "prompt", "how does halt work"),
		// Bash, the word as an argument, a path, a pattern, a string.
		toolInput(t, "command", `grep -i "crash\|halt" app.log`),
		toolInput(t, "command", `grep -E 'reboot|shutdown' /var/log/syslog`),
		toolInput(t, "command", `echo "reboot required"`),
		toolInput(t, "command", "cat /var/run/reboot-required"),
		toolInput(t, "command", "ls -la /var/log/shutdown.log"),
		toolInput(t, "command", "docker logs web | grep shutdown"),
		toolInput(t, "command", "git log --grep=halt"),
		toolInput(t, "command", `python3 -c "print('halt')"`),
		`{"command":"curl 'http://t.example/?a=1&reboot=1'"}`,
		`{"command":"curl \"http://t.example/?a&halt\""}`,
		toolInput(t, "command", `curl -d '{"text":"reboot now"}' http://t.example/api`),
		toolInput(t, "command", "man shutdown"),
		toolInput(t, "command", "which reboot"),
		toolInput(t, "command", "ls; halt-on-error.sh"),
		toolInput(t, "command", "reboot-check --dry-run"),
		toolInput(t, "command", "echo init 0 skipped"),
		toolInput(t, "command", "shutdown.sh"),
		toolInput(t, "command", "terraform init 0.12"),
		// A terminal session: the word inside what is typed, not as the command.
		toolInput(t, "session_id", "s1", "text", "show reboot history"),
		toolInput(t, "session_id", "s1", "text", "SELECT * FROM events WHERE kind = 'shutdown';"),
		toolInput(t, "session_id", "reboot", "keys", "enter"),
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("stopped although nothing is shut down: %s", s)
		}
		if !old.MatchString(s) {
			t.Errorf("the old pattern let this pass already, the case proves nothing: %s", s)
		}
	}
}

func TestDestructiveCommandPattern(t *testing.T) {
	re := regexp.MustCompile(DestructiveCommandPattern)
	old := regexp.MustCompile(destructiveRuleOldPattern)

	// The other alternatives match as before, wherever they stand.
	same := []string{
		toolInput(t, "command", "rm -rf /"),
		toolInput(t, "command", "sudo RM -RF /var"),
		toolInput(t, "command", "mkfs.ext4 /dev/sdb1"),
		toolInput(t, "command", "dd if=/dev/zero of=/dev/sda"),
		toolInput(t, "command", ":(){ :|:& };:"),
		toolInput(t, "command", "echo x > /dev/sda"),
		toolInput(t, "file_path", "/tmp/x.sh", "content", "mkfs.ext4 /dev/sdb1\n"),
		toolInput(t, "command", "ls -la"),
		toolInput(t, "command", "rm -r ./build"),
		toolInput(t, "command", "dd of=/tmp/x bs=1 count=1"),
		toolInput(t, "query", "how to format a disk"),
	}
	for _, s := range same {
		if got, want := re.MatchString(s), old.MatchString(s); got != want {
			t.Errorf("match = %v, was %v before: %s", got, want, s)
		}
	}
	hit := []string{
		toolInput(t, "command", "reboot"),
		toolInput(t, "command", "sudo shutdown -h now"),
		toolInput(t, "command", "ls && reboot"),
		toolInput(t, "text", "shutdown now\n"),
	}
	for _, s := range hit {
		if !re.MatchString(s) || !old.MatchString(s) {
			t.Errorf("a shutdown command passed (new %v, old %v): %s", re.MatchString(s), old.MatchString(s), s)
		}
	}
	miss := []string{
		toolInput(t, "file_path", "/tmp/T.java", "content", "    mockWebServer.shutdown();\n"),
		toolInput(t, "file_path", "/tmp/notes.md", "content", "Reboot the device after the update."),
		toolInput(t, "command", `grep -c "shutdown" app.log`),
		toolInput(t, "command", "cat /var/run/reboot-required"),
		toolInput(t, "query", "graceful shutdown in go"),
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("stopped although nothing is shut down: %s", s)
		}
		if !old.MatchString(s) {
			t.Errorf("the old pattern let this pass already, the case proves nothing: %s", s)
		}
	}
}

// The seeds still write the patterns the migration looks for.
func TestShutdownRuleOldPatternsCompile(t *testing.T) {
	for _, p := range []string{shutdownRuleOldPattern, destructiveRuleOldPattern, ShutdownCommandPattern, DestructiveCommandPattern} {
		if _, err := regexp.Compile(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, tokens := range ShutdownArgvRules {
		for _, tok := range tokens {
			if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, " \t|;&$`'\"") {
				t.Errorf("token %q of %v is not a plain argv token", tok, tokens)
			}
		}
	}
}

type seedRule struct {
	id                                int64
	name, matchType, pattern, action  string
	message, timeoutAction            string
	enabled, timeoutEnabled           bool
	priority, timeoutSeconds, ordinal int
}

func rulesNamedLike(t *testing.T, d *DB, prefix string) []seedRule {
	t.Helper()
	rows, err := d.Query(`
SELECT id, name, match_type, pattern, action, message, timeout_action, enabled, timeout_enabled, priority, timeout_seconds
  FROM intercept_rules WHERE name LIKE $1 ORDER BY id`, prefix+"%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []seedRule
	for rows.Next() {
		var r seedRule
		if err := rows.Scan(&r.id, &r.name, &r.matchType, &r.pattern, &r.action, &r.message, &r.timeoutAction, &r.enabled, &r.timeoutEnabled, &r.priority, &r.timeoutSeconds); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNarrowShutdownRules(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() }) // after the cleanup below

	// Own rule names, so the built-in rows of this database stay out of it.
	tag := fmt.Sprintf("[test %d] ", time.Now().UnixNano())
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM intercept_rules WHERE name LIKE $1`, tag+"%") })
	insert := func(name, typ, pattern, action, message string, enabled bool, priority int, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) int64 {
		t.Helper()
		r, err := d.CreateInterceptRule(tag+name, "tool_input", typ, pattern, action, message, priority, enabled, timeoutEnabled, timeoutSeconds, timeoutAction)
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	run := func(shutdown, destructive string) {
		t.Helper()
		if err := d.narrowShutdownRules(tag+shutdown, tag+destructive); err != nil {
			t.Fatal(err)
		}
	}
	byID := func(rules []seedRule, id int64) seedRule {
		t.Helper()
		for _, r := range rules {
			if r.id == id {
				return r
			}
		}
		t.Fatalf("rule %d is gone", id)
		return seedRule{}
	}

	t.Run("untouched rules are narrowed, the operator's settings carried over", func(t *testing.T) {
		// The operator turned the rule off, set it to ask and changed priority,
		// message and timeout. Only the pattern is the original.
		sid := insert("A shutdown", "regex", shutdownRuleOldPattern, "ask", "my message", false, 77, true, 45, "allow")
		did := insert("A destructive", "regex", destructiveRuleOldPattern, "deny", destructiveRuleOldMessage, true, 100, false, 60, "deny")
		run("A shutdown", "A destructive")

		rules := rulesNamedLike(t, d, tag+"A ")
		s := byID(rules, sid)
		if s.matchType != "regex" || s.pattern != ShutdownCommandPattern {
			t.Fatalf("shutdown rule: %s %q", s.matchType, s.pattern)
		}
		if s.action != "ask" || s.message != "my message" || s.enabled || s.priority != 77 || !s.timeoutEnabled || s.timeoutSeconds != 45 || s.timeoutAction != "allow" {
			t.Fatalf("the operator's settings on the shutdown rule changed: %+v", s)
		}
		dr := byID(rules, did)
		if dr.pattern != DestructiveCommandPattern || dr.message != destructiveRuleMessage || !dr.enabled || dr.action != "deny" || dr.priority != 100 {
			t.Fatalf("destructive rule: %+v", dr)
		}
		argv := map[string]seedRule{}
		for _, r := range rules {
			if r.matchType == "argv" {
				argv[r.pattern] = r
			}
		}
		if len(argv) != len(ShutdownArgvRules) || len(rules) != 2+len(ShutdownArgvRules) {
			t.Fatalf("%d parsed-command rules among %d rows, want %d", len(argv), len(rules), len(ShutdownArgvRules))
		}
		for _, tokens := range ShutdownArgvRules {
			p, _ := json.Marshal(tokens)
			r, ok := argv[string(p)]
			if !ok {
				t.Fatalf("no rule for %s", p)
			}
			if r.name != tag+"A shutdown: "+strings.Join(tokens, " ") {
				t.Fatalf("name %q", r.name)
			}
			if r.action != "ask" || r.message != "my message" || r.enabled || r.priority != 77 || !r.timeoutEnabled || r.timeoutSeconds != 45 || r.timeoutAction != "allow" {
				t.Fatalf("parsed-command rule does not carry the operator's settings: %+v", r)
			}
		}

		// A second run changes nothing and adds nothing.
		run("A shutdown", "A destructive")
		again := rulesNamedLike(t, d, tag+"A ")
		if fmt.Sprint(again) != fmt.Sprint(rules) {
			t.Fatalf("second run changed the rules:\n%v\n%v", rules, again)
		}
	})

	t.Run("an edited pattern stays", func(t *testing.T) {
		const mine = `\b(?:shutdown|reboot)\b`
		const mineDestructive = `(?i)\bmkfs`
		sid := insert("B shutdown", "regex", mine, "deny", "m", true, 100, false, 60, "deny")
		did := insert("B destructive", "regex", mineDestructive, "deny", destructiveRuleOldMessage, true, 100, false, 60, "deny")
		run("B shutdown", "B destructive")
		rules := rulesNamedLike(t, d, tag+"B ")
		if len(rules) != 2 {
			t.Fatalf("%d rows, want the two edited rules only: %+v", len(rules), rules)
		}
		if s := byID(rules, sid); s.pattern != mine {
			t.Fatalf("edited shutdown pattern rewritten: %q", s.pattern)
		}
		if dr := byID(rules, did); dr.pattern != mineDestructive || dr.message != destructiveRuleOldMessage {
			t.Fatalf("edited destructive rule rewritten: %+v", dr)
		}
	})

	t.Run("a rule of another type with the same text stays", func(t *testing.T) {
		sid := insert("C shutdown", "string", shutdownRuleOldPattern, "deny", "m", true, 100, false, 60, "deny")
		run("C shutdown", "C destructive")
		rules := rulesNamedLike(t, d, tag+"C ")
		if len(rules) != 1 || byID(rules, sid).pattern != shutdownRuleOldPattern {
			t.Fatalf("string rule touched: %+v", rules)
		}
	})

	t.Run("a deleted rule is not brought back", func(t *testing.T) {
		did := insert("D destructive", "regex", destructiveRuleOldPattern, "deny", "my own text", true, 100, false, 60, "deny")
		run("D shutdown", "D destructive")
		rules := rulesNamedLike(t, d, tag+"D ")
		if len(rules) != 1 {
			t.Fatalf("%d rows, want the destructive rule only: %+v", len(rules), rules)
		}
		// The destructive rule is narrowed on its own; an edited message is kept.
		if dr := byID(rules, did); dr.pattern != DestructiveCommandPattern || dr.message != "my own text" {
			t.Fatalf("destructive rule: %+v", dr)
		}
	})

	t.Run("the rule twice gives one set of parsed-command rules", func(t *testing.T) {
		first := insert("F shutdown", "regex", shutdownRuleOldPattern, "deny", "first", true, 100, false, 60, "deny")
		second := insert("F shutdown", "regex", shutdownRuleOldPattern, "ask", "second", true, 90, false, 60, "deny")
		run("F shutdown", "F destructive")
		rules := rulesNamedLike(t, d, tag+"F ")
		if len(rules) != 2+len(ShutdownArgvRules) {
			t.Fatalf("%d rows, want both rules and one set of %d: %+v", len(rules), len(ShutdownArgvRules), rules)
		}
		if byID(rules, first).pattern != ShutdownCommandPattern || byID(rules, second).pattern != ShutdownCommandPattern {
			t.Fatalf("not both narrowed: %+v", rules)
		}
		for _, r := range rules {
			if r.matchType == "argv" && (r.action != "deny" || r.message != "first") {
				t.Fatalf("the set does not follow the first rule: %+v", r)
			}
		}
	})

	t.Run("an allow rule gets no parsed-command rules", func(t *testing.T) {
		sid := insert("E shutdown", "regex", shutdownRuleOldPattern, "allow", "m", true, 100, false, 60, "deny")
		run("E shutdown", "E destructive")
		rules := rulesNamedLike(t, d, tag+"E ")
		if len(rules) != 1 || byID(rules, sid).pattern != ShutdownCommandPattern {
			t.Fatalf("allow rule: %+v", rules)
		}
	})
}

// builtinShutdownState reads the built-in shutdown rules of a database.
func builtinShutdownState(t *testing.T, d *DB) (shutdown, destructive string, argv []string, flag string) {
	t.Helper()
	for _, r := range rulesNamedLike(t, d, shutdownRuleName) {
		switch {
		case r.name == shutdownRuleName:
			shutdown = r.pattern
		case r.matchType == "argv":
			argv = append(argv, r.pattern)
		}
	}
	for _, r := range rulesNamedLike(t, d, destructiveRuleName) {
		destructive = r.pattern
	}
	flag, _, err := d.GetSetting("intercept_default_rules_v4")
	if err != nil {
		t.Fatal(err)
	}
	return shutdown, destructive, argv, flag
}

// Open runs the v4 seed: on a new database, on one that ran v1 to v3 before it,
// and never a second time.
func TestSeedInterceptRulesV4OnOpen(t *testing.T) {
	dsn := scratchDSN(t, "seedv4")
	open := func() *DB {
		t.Helper()
		d, err := Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	wantArgv := make([]string, 0, len(ShutdownArgvRules))
	for _, tokens := range ShutdownArgvRules {
		p, _ := json.Marshal(tokens)
		wantArgv = append(wantArgv, string(p))
	}
	check := func(d *DB, when string) {
		t.Helper()
		shutdown, destructive, argv, flag := builtinShutdownState(t, d)
		if shutdown != ShutdownCommandPattern || destructive != DestructiveCommandPattern || flag != "done" {
			t.Fatalf("%s: shutdown %q, destructive %q, flag %q", when, shutdown, destructive, flag)
		}
		if fmt.Sprint(argv) != fmt.Sprint(wantArgv) {
			t.Fatalf("%s: parsed-command rules %v, want %v", when, argv, wantArgv)
		}
	}

	d := open()
	check(d, "new database")

	// Back to what v1 to v3 left behind, the way a database from before this seed looks.
	for _, q := range []string{
		`DELETE FROM intercept_rules WHERE name LIKE '` + shutdownRuleName + `: %'`,
		`DELETE FROM settings WHERE key = 'intercept_default_rules_v4'`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $2 WHERE name = $1`, shutdownRuleName, shutdownRuleOldPattern); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $2, message = $3 WHERE name = $1`, destructiveRuleName, destructiveRuleOldPattern, destructiveRuleOldMessage); err != nil {
		t.Fatal(err)
	}
	if shutdown, _, argv, flag := builtinShutdownState(t, d); shutdown != shutdownRuleOldPattern || len(argv) != 0 || flag != "" {
		t.Fatalf("the earlier state was not restored: %q %v %q", shutdown, argv, flag)
	}
	d.Close()
	d = open()
	check(d, "database from before the seed")

	// What the operator changes afterwards stays: the seed does not run again.
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, shutdownRuleName+": halt"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $2 WHERE name = $1`, shutdownRuleName, shutdownRuleOldPattern); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = open()
	defer d.Close()
	shutdown, _, argv, _ := builtinShutdownState(t, d)
	if shutdown != shutdownRuleOldPattern || len(argv) != len(ShutdownArgvRules)-1 {
		t.Fatalf("the seed ran again over the operator's changes: %q, %d parsed-command rules", shutdown, len(argv))
	}
}
