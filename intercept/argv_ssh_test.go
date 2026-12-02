package intercept

import "testing"

// A deny or ask rule on a command also holds for the command ssh runs on another
// machine: the words after the destination are a command line of their own.
func TestArgvDenyThroughSSH(t *testing.T) {
	match := []struct{ name, rule, cmd string }{
		{"remote command", `["reboot"]`, "ssh host reboot"},
		{"user and host", `["reboot"]`, "ssh root@10.0.0.5 reboot"},
		{"options with values", `["reboot"]`, "ssh -i key -p 2222 -o StrictHostKeyChecking=no u@h reboot"},
		{"attached option value", `["reboot"]`, "ssh -p2222 -oBatchMode=yes h reboot"},
		{"grouped flags, last takes a value", `["reboot"]`, "ssh -tti key h reboot"},
		{"double dash", `["reboot"]`, "ssh -- h reboot"},
		{"quoted remote line", `["shutdown"]`, "ssh -i k u@h 'sudo shutdown -h now'"},
		{"remote line in several words", `["shutdown"]`, "ssh h sudo shutdown -h now"},
		{"remote compound", `["reboot"]`, `ssh h "cd /tmp && reboot"`},
		{"remote shell -c", `["reboot"]`, `ssh h "bash -c 'reboot'"`},
		{"two-token rule", `["init","6"]`, "ssh h init 6"},
		{"path qualified ssh", `["reboot"]`, "/usr/bin/ssh h reboot"},
		{"sshpass", `["reboot"]`, "sshpass -p x ssh h reboot"},
		{"sshpass file", `["reboot"]`, "sshpass -f /tmp/pw ssh -o A=b h reboot"},
		{"sshpass env", `["reboot"]`, "sshpass -e ssh h reboot"},
		{"wrapped ssh", `["reboot"]`, "timeout 30 ssh h reboot"},
		{"ssh in a pipeline", `["reboot"]`, "echo ok | ssh h reboot"},
		{"ssh through ssh", `["reboot"]`, "ssh jump ssh inner reboot"},
		{"expansion next to the command", `["reboot"]`, `ssh h "$PREFIX" ';' reboot`},
		{"destination from a variable", `["reboot"]`, `ssh "$HOST" reboot`},
	}
	for _, c := range match {
		t.Run(c.name, func(t *testing.T) {
			for _, action := range []string{"deny", "ask"} {
				dec, ok := matchSingleArgvRule(action, c.rule, "Bash", bashInput(c.cmd))
				if !ok || dec.Action != action {
					t.Fatalf("%s rule %s did not match %q (ok %v, %+v)", action, c.rule, c.cmd, ok, dec)
				}
			}
		})
	}

	noMatch := []struct{ name, rule, cmd string }{
		{"no remote command", `["reboot"]`, "ssh host"},
		{"destination named like the command", `["reboot"]`, "ssh reboot ls"},
		{"destination named like the command, with options", `["reboot"]`, "ssh -p 22 reboot ls"},
		{"option value named like the command", `["reboot"]`, "ssh -l reboot h ls"},
		{"attached option value named like the command", `["reboot"]`, "ssh -lreboot h ls"},
		{"word of a remote grep", `["reboot"]`, `ssh host "grep reboot /var/log/syslog"`},
		{"argument of a remote echo", `["reboot"]`, "ssh h echo reboot"},
		{"remote path that only contains the word", `["reboot"]`, "ssh h cat /var/log/reboot"},
		{"another remote command", `["reboot"]`, "ssh h uptime"},
		{"second token differs", `["init","6"]`, "ssh h init 3"},
		{"scp is not ssh", `["reboot"]`, "scp reboot h:/tmp/"},
		{"ssh-keygen is not ssh", `["reboot"]`, "ssh-keygen -f reboot"},
		{"nothing after the options", `["reboot"]`, "ssh -p 22"},
		{"sshpass password named like the command", `["reboot"]`, "sshpass -p reboot ssh h ls"},
	}
	for _, c := range noMatch {
		t.Run(c.name, func(t *testing.T) {
			if dec, ok := matchSingleArgvRule("deny", c.rule, "Bash", bashInput(c.cmd)); ok {
				t.Fatalf("deny rule %s matched %q: %+v", c.rule, c.cmd, dec)
			}
		})
	}

	// An allow rule is never widened by this: it holds for one simple command only.
	if dec, ok := matchSingleArgvRule("allow", `["uptime"]`, "Bash", bashInput("ssh h uptime")); ok {
		t.Fatalf("allow rule matched a remote command: %+v", dec)
	}
}

// The remote line is parsed at most as deep as the other nested payloads.
func TestArgvSSHNestingIsBounded(t *testing.T) {
	cmd := "reboot"
	for i := 0; i < argvMaxNestedPayloads; i++ {
		cmd = "ssh h" + string(rune('0'+i)) + " " + cmd
	}
	if _, ok := matchSingleArgvRule("deny", `["reboot"]`, "Bash", bashInput(cmd)); !ok {
		t.Fatalf("%d ssh hops must still match: %q", argvMaxNestedPayloads, cmd)
	}
	cmd = "ssh deeper " + cmd
	if dec, ok := matchSingleArgvRule("deny", `["reboot"]`, "Bash", bashInput(cmd)); ok {
		t.Fatalf("beyond the nesting bound the walk must stop, got %+v for %q", dec, cmd)
	}
}
