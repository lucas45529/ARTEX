package intercept

import (
	"strings"
)

// The directory layer's tools (NetExec, Certipy, the impacket scripts,
// evil-winrm, bloodyAD, …) take their target as a bare host name far more often
// than as a URL, and a bare name is exactly what the general command-string
// rules in scan() cannot read: "dc01.corp.local" is a valid file name too, so
// the gate would see no target at all and let the call through unexamined.
//
// This file reads the target out of the flags those programs are known by. It
// never guesses beyond a fixed table: a program that is not listed keeps the
// behaviour it has today, and only the value of a listed flag counts, so a path
// or a user name that happens to sit next to it stays untargeted.
//
// The table is keyed by argvProgramName (basename, lower case, no version
// suffix) and holds whole flags. Abbreviations are not expanded except where
// the tool itself has no long form.

// hostFlagPrograms maps a known program to the flags whose value names a
// network target. A value is read with the plain-host rules: a name, an
// address or name:port.
var hostFlagPrograms = map[string][]string{
	// NetExec protocol clients. -t is the thread count, the target is positional.
	"nxc":        {"--target"},
	"netexec":    {"--target"},
	"certipy":    {"-target", "--target", "-dc-ip", "-dc-host", "-ns", "-target-ip"},
	"evil-winrm": {"-i"},
	// bloodyAD names the DC as --host, and -H on the new client.
	"bloodyad": {"--host", "-H"},
	// ADCS abuse (target account via -t, its KDC via --dc-ip) and AD DNS record
	// abuse (the DC positionally, its KDC via -dc-ip).
	"pywhisker":  {"--dc-ip"},
	"adidnsdump": {"-dc-ip"},
	// BloodHound collection.
	"bloodhound-python": {"-dc", "--dc", "--ns", "-ns", "--host"},
	// Kerberos enumeration and spraying.
	"kerbrute": {"--dc", "--domain"},
	// SMB and LDAP clients.
	"smbclient":  {"-L", "--list", "-I"},
	"smbmap":     {"-H", "--host", "-d"},
	"rpcclient":  {"-I"},
	"ldapsearch": {"-H", "-h"},
	// Misc.
	"enum4linux":    {"-u", "-a"},
	"enum4linux-ng": {"-u", "-a"},
	"rpcdump.py":    {"-target-ip", "-dc-ip"},
}

// positionalTargets maps a program to where its target sits as a bare positional
// argument instead of a flag value. "proto" means: the first word is the protocol
// client (smb, ldap, winrm, …), the target follows it.
var positionalTargets = map[string]string{
	"nxc": "proto", "netexec": "proto",
	"adidnsdump": "first",
}

// impacketHostFlags are the flags of the impacket example scripts that name a
// target. Every impacket script gets them: the family shares one argument
// contract, and the ones that lack a flag simply never see it.
var impacketHostFlags = []string{"-dc-ip", "-dc-host", "-target-ip", "-ns", "-host"}

// impacketPrograms are the script names impacket installs, without the
// directory they live in.
var impacketPrograms = map[string]bool{
	"psexec.py": true, "smbexec.py": true, "wmiexec.py": true, "atexec.py": true,
	"dcomexec.py": true, "secretsdump.py": true, "smbclient.py": true,
	"getnpusers.py": true, "getuserspns.py": true, "gettgt.py": true,
	"getst.py": true, "ntlmrelayx.py": true, "rpcdump.py": true,
	"samrdump.py": true, "lookupsid.py": true, "netview.py": true,
	"finddelegation.py": true, "getadusers.py": true, "goldenpac.py": true,
	"raisechild.py": true, "ticketer.py": true, "addcomputer.py": true,
	"rbcd.py": true, "dnstool.py": true, "machineaccountquota.py": true,
	"describeTicket.py": true, "getarch.py": true, "ifmap.py": true,
	"mimikatz.py": true, "mssqlclient.py": true, "registry-read.py": true,
	"services.py": true, "sniff.py": true, "split.py": true, "ssclient.py": true,
	"vss.py": true, "wsmangenum.py": true, "esentutl.py": true, "karmaSMB.py": true,
}

// hostFlagsOf returns the target flags of a program token, nil when the program
// is not in the table.
func hostFlagsOf(program string) []string {
	name := argvProgramName(program)
	if impacketPrograms[name] || strings.HasPrefix(name, "impacket-") {
		// impacket installs its scripts as impacket-<name>; a call through the
		// python file directly keeps the .py name.
		if flags, ok := hostFlagPrograms[name]; ok {
			return flags
		}
		return impacketHostFlags
	}
	return hostFlagPrograms[name]
}

// scanHostFlags reads the targets a command declares through the listed flags.
// It works on the raw command text: the flag/value pairing has to survive
// quoting, so the text is split leniently on blanks and quotes are trimmed,
// unlike ParseSimpleCommand which refuses pipelines.
//
// argv is the whole command, one token per element, already unquoted.
func (l *targetList) scanHostFlags(program string, argv []string) {
	flags := hostFlagsOf(program)
	if len(flags) == 0 {
		return
	}
	// "--target=host" and "-target=host" carry the value in the same token.
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		flag, value, inline := strings.Cut(tok, "=")
		if !containsString(flags, flag) {
			continue
		}
		if !inline {
			if i+1 >= len(argv) {
				continue
			}
			value = argv[i+1]
			i++
		}
		l.addFlagValue(value)
	}
	l.scanPositionalTarget(program, argv)
}

// scanPositionalTarget reads a target that sits as a bare positional argument.
// It only runs for the programs of positionalTargets: the general rules cannot
// read a bare name, and guessing it for every program would turn file names into
// targets.
func (l *targetList) scanPositionalTarget(program string, argv []string) {
	kind, ok := positionalTargets[argvProgramName(program)]
	if !ok {
		return
	}
	switch kind {
	case "proto":
		// nxc <protocol> <target> …: only the word directly after the protocol is
		// read. The words behind the flags are account names far more often than
		// hosts, and a wrong name would fail resolution and block the call.
		if len(argv) < 2 || !nxcProtocols[argv[0]] || strings.HasPrefix(argv[1], "-") {
			return
		}
		l.addFlagValue(argv[1])
	case "first":
		// The host is a positional of the argument list, but not necessarily the
		// first token: the account and the password stand in front of it with their
		// flags. Only a value that looks like a host name counts.
		for _, tok := range argv {
			if !looksLikeHost(tok) {
				continue
			}
			l.addFlagValue(tok)
			return
		}
	}
}

// nxcProtocols are the protocol client names of NetExec's first word.
var nxcProtocols = map[string]bool{
	"smb": true, "ssh": true, "ldap": true, "winrm": true, "mssql": true,
	"rdp": true, "ftp": true, "wmi": true, "vnc": true, "nfs": true,
	"ldaps": true, "http": true, "sftp": true,
}

// addFlagValue adds one flag value as a target. It accepts a bare name, a bare
// address and name:port; it refuses a value that is clearly not a host (a
// path, a file, a pure number) so that "-t 20" stays untargeted.
func (l *targetList) addFlagValue(v string) {
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if v == "" || strings.HasPrefix(v, "-") {
		return
	}
	if strings.ContainsAny(v, `/\`) {
		return
	}
	if t, ok := NormalizeTarget(v); ok {
		if t.Kind == TargetDomain && !validHostname(t.Host) {
			return
		}
		l.add(t)
		return
	}
	// name:port is not a NormalizeTarget form.
	if host, port, ok := strings.Cut(v, ":"); ok {
		if n := validPort(port); n != 0 {
			if _, host, ok := normalizeHost(host, false); ok {
				l.add(Target{Kind: TargetDomain, Host: host, Port: n})
			}
		}
	}
}

// looksLikeHost reports whether a bare token reads as a host name: a dot, an
// alphabetic top label and no path separator. A user name, a password or a file
// name without a dot fails it.
func looksLikeHost(tok string) bool {
	if strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, `/\\`) {
		return false
	}
	host, _, _ := strings.Cut(tok, ":")
	if !strings.Contains(host, ".") {
		return false
	}
	label := host[strings.LastIndexByte(host, '.')+1:]
	if label == "" {
		return false
	}
	for i := 0; i < len(label); i++ {
		if c := label[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// commandWrappers are the launchers that only pass their own arguments on to the
// real program; the target flags belong to what follows them.
var commandWrappers = map[string]bool{
	"sudo": true, "env": true, "time": true, "exec": true, "command": true,
	"nohup": true, "timeout": true, "stdbuf": true, "nice": true, "proxychains4": true,
}

// scanCommandFlags reads the target flags of every simple command in a command
// line. Segments are split at the shell separators so that a pipeline keeps the
// program of each part; a segment whose first token is an assignment or a wrapper
// is skipped down to its program.
func (l *targetList) scanCommandFlags(cmd string) {
	for _, segment := range splitSegments(cmd) {
		tokens := splitCommand(segment)
		for len(tokens) > 0 {
			first := tokens[0]
			if strings.Contains(first, "=") && !strings.HasPrefix(first, "=") && !strings.HasPrefix(first, "-") {
				tokens = tokens[1:] // FOO=bar before the program
				continue
			}
			if commandWrappers[argvProgramName(first)] {
				tokens = tokens[1:]
				// a wrapper's own flags (-n, -u user) are skipped as long as they
				// start with '-'
				for len(tokens) > 0 && strings.HasPrefix(tokens[0], "-") {
					tokens = tokens[1:]
				}
				continue
			}
			break
		}
		if len(tokens) == 0 {
			continue
		}
		l.scanHostFlags(tokens[0], tokens[1:])
		l.scanUNCShare(tokens[0], tokens[1:])
	}
}

// scanUNCShare reads the host of an SMB/DFS path the impacket scripts take as
// "//host/share" or "\\\\host\\share" (smbclient.py, secretsdump.py, psexec.py …).
// Without the protocol a share path names no URL, so the general rules miss it.
func (l *targetList) scanUNCShare(program string, argv []string) {
	if !impacketPrograms[argvProgramName(program)] && !strings.HasPrefix(argvProgramName(program), "impacket-") {
		return
	}
	for _, tok := range argv {
		if strings.HasPrefix(tok, "-") || !strings.ContainsAny(tok, `/\\`) {
			continue
		}
		// "corp.local/a:pw@dc01.corp.local" names the DC behind the principal.
		if at := strings.LastIndexByte(tok, '@'); at >= 0 {
			tok = tok[at+1:]
		}
		tok = strings.TrimLeft(tok, `/\\`)
		host, _, _ := strings.Cut(tok, "/")
		host, _, _ = strings.Cut(host, `\\`)
		if host == "" {
			continue
		}
		if t, ok := NormalizeTarget(host); ok && t.Kind != TargetCIDR {
			l.add(t)
		}
	}
}

// splitSegments splits a command line at the unquoted shell separators that end
// a simple command.
func splitSegments(cmd string) []string {
	var (
		out []string
		cur strings.Builder
		q   byte
	)
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if q != 0 {
			cur.WriteByte(c)
			if c == q || (c == '\\' && q == '"') {
				q = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			q = c
			cur.WriteByte(c)
		case ';', '|', '&', '\n':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

// splitCommand splits a command line into tokens for flag reading: blank
// separated, single and double quotes group, a backslash escapes the next
// character. It is lossy on purpose — the strict grammar lives in argv.go and
// the gate reads flags even from a pipeline.
func splitCommand(cmd string) []string {
	var (
		out []string
		cur strings.Builder
		in  bool
	)
	flush := func() {
		if in {
			out = append(out, cur.String())
			cur.Reset()
			in = false
		}
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch c {
		case ' ', '\t', '\n', ';', '&', '|':
			flush()
		case '\\':
			if i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
				in = true
			}
		case '\'', '"':
			in = true
			for i++; i < len(cmd) && cmd[i] != c; i++ {
				cur.WriteByte(cmd[i])
			}
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	flush()
	return out
}
