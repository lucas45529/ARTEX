package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// The built-in shutdown rules used to match a bare word anywhere in the input of
// every gated tool: prose ("crash or halt"), code (server.shutdown()), a search
// query, the content of a file being written. They now match a command.
//
// A regex rule sees the raw JSON input, so the new pattern is tied to the fields
// that carry a command line (command of Bash, shell_open and Monitor; text and
// paste of shell_send) and, inside the value, to the place where a command
// starts. For Bash the parsed-command rules next to it (match type argv) are the
// exact check: they see through wrappers, compound commands, shell -c and ssh.

const (
	shutdownRuleName       = "[built-in] Shutdown / reboot"
	shutdownRuleOldPattern = `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`

	destructiveRuleName       = "[built-in] Destructive system commands"
	destructiveRuleOldPattern = `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`
	destructiveRuleOldMessage = "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)"
	destructiveRuleMessage    = "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown or reboot / overwriting disk devices)"
)

// commandPositionPattern builds a regex over the raw JSON tool input that matches
// one of words where a command starts inside a command-carrying field: at the
// start of the value or after ; & && || or a line break, behind sudo-style
// prefixes and systemctl, with or without a path. The value is walked in JSON
// units (a character or an escape pair), so the match cannot leave the field and
// an escaped backslash is never read as a line break.
func commandPositionPattern(words string) string {
	const (
		ws   = `(?:\s|\\t)`
		amp  = `(?:&|\\u0026)` // an encoder may write & as \u0026
		opts = `(?:-[\w=-]+` + ws + `+)*`
		path = `(?:[\w./-]*/)?`
	)
	return `"(?i:command|text|paste)"\s*:\s*"` +
		`(?:(?:[^"\\]|\\.)*?(?:;|` + amp + `{1,2}|\|\||\\n|\\r))?` + ws + `*` +
		`(?:` + path + `(?:sudo|doas|nohup|exec|command|time)` + ws + `+` + opts + `)*` +
		`(?:` + path + `systemctl` + ws + `+` + opts + `)?` +
		path + `(?:` + words + `)` +
		`(?:\s|\\[tnr]|[;|)"]|` + amp + `|$)`
}

// ShutdownCommandPattern is the pattern of the built-in shutdown rule.
var ShutdownCommandPattern = commandPositionPattern(`shutdown|reboot|halt|poweroff|init(?:\s|\\t)+[06]`)

// DestructiveCommandPattern is the pattern of the built-in destructive-command
// rule: its other alternatives as they were, shutdown and reboot as commands.
var DestructiveCommandPattern = `(?i:\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|>\s*/dev/sd))|` + commandPositionPattern(`shutdown|reboot`)

// ShutdownArgvRules are the parsed-command forms of the built-in shutdown rule.
var ShutdownArgvRules = [][]string{
	{"shutdown"}, {"reboot"}, {"halt"}, {"poweroff"},
	{"init", "0"}, {"init", "6"},
	{"systemctl", "reboot"}, {"systemctl", "poweroff"}, {"systemctl", "halt"},
}

// seedDefaultInterceptRulesV4 narrows the built-in shutdown rules from a word to a
// command. Own flag, so it runs once on databases that already ran v1 to v3. A
// rule whose pattern was edited, and a rule that was deleted, stays as it is.
func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	if err := d.narrowShutdownRules(shutdownRuleName, destructiveRuleName); err != nil {
		return err
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}

// narrowShutdownRules rewrites the two rules, found by name and by their original
// pattern. The parsed-command rules take over what the operator set on the
// shutdown rule (enabled, priority, action, message, timeout).
func (d *DB) narrowShutdownRules(shutdownName, destructiveName string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	type found struct {
		id                      int64
		enabled, timeoutEnabled bool
		priority, timeoutSecs   int
		action, message         string
		timeoutAction           string
	}
	rows, err := tx.Query(`
SELECT id, enabled, priority, action, message, timeout_enabled, timeout_seconds, timeout_action
  FROM intercept_rules
 WHERE name = $1 AND match_target = 'tool_input' AND match_type = 'regex' AND pattern = $2
 ORDER BY id
   FOR UPDATE`, shutdownName, shutdownRuleOldPattern)
	if err != nil {
		return fmt.Errorf("rule %q: %w", shutdownName, err)
	}
	var rules []found
	for rows.Next() {
		var f found
		if err := rows.Scan(&f.id, &f.enabled, &f.priority, &f.action, &f.message, &f.timeoutEnabled, &f.timeoutSecs, &f.timeoutAction); err != nil {
			rows.Close()
			return err
		}
		rules = append(rules, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, f := range rules {
		if _, err := tx.Exec(`UPDATE intercept_rules SET pattern = $2 WHERE id = $1`, f.id, ShutdownCommandPattern); err != nil {
			return fmt.Errorf("rule %q: %w", shutdownName, err)
		}
		// An allow rule on a parsed command is another kind of rule (always-allow);
		// only a rule that stops or asks gets the parsed forms.
		if f.action != "deny" && f.action != "ask" {
			continue
		}
		for _, tokens := range ShutdownArgvRules {
			pattern, err := json.Marshal(tokens)
			if err != nil {
				return err
			}
			name := shutdownName + ": " + strings.Join(tokens, " ")
			if _, err := tx.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, $2, $3, 'tool_input', 'argv', $4, $5, $6, $7, $8, $9
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1 AND match_type = 'argv' AND pattern = $4)`,
				name, f.enabled, f.priority, string(pattern), f.action, f.message, f.timeoutEnabled, f.timeoutSecs, f.timeoutAction,
			); err != nil {
				return fmt.Errorf("rule %q: %w", name, err)
			}
		}
	}
	if _, err := tx.Exec(`
UPDATE intercept_rules
   SET pattern = $3, message = CASE WHEN message = $4 THEN $5 ELSE message END
 WHERE name = $1 AND match_target = 'tool_input' AND match_type = 'regex' AND pattern = $2`,
		destructiveName, destructiveRuleOldPattern, DestructiveCommandPattern, destructiveRuleOldMessage, destructiveRuleMessage,
	); err != nil {
		return fmt.Errorf("rule %q: %w", destructiveName, err)
	}
	return tx.Commit()
}
