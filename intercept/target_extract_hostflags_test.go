package intercept

import "testing"

// The directory layer names its target in a flag value, and those values are
// bare host names as often as addresses. The general command-string rules cannot
// read a bare name (a file name is a valid host name too), so the call would
// reach the scope gate without a target. These cases pin the flag table: which
// value counts as a target, and which value next to it does not.
func TestExtractReadsTargetFlagsOfDirectoryTools(t *testing.T) {
	dc := Target{TargetDomain, "dc01.corp.local", 0}
	for _, c := range []struct {
		what string
		cmd  string
		want []Target
	}{
		{"certipy target and dc-ip",
			"certipy find -u a@corp.local -p pw -dc-ip 203.0.113.5 -target dc01.corp.local",
			[]Target{{TargetIP, "203.0.113.5", 0}, dc}},
		{"certipy inline value", "certipy find --target=dc01.corp.local", []Target{dc}},
		{"certipy without a target flag", "certipy find -u a@corp.local -p pw", nil},
		{"evil-winrm", "evil-winrm -i win01.corp.local -u a -p b", []Target{{TargetDomain, "win01.corp.local", 0}}},
		{"evil-winrm, scripts dir is no target", "evil-winrm -i win01.corp.local -s /opt/scripts", []Target{{TargetDomain, "win01.corp.local", 0}}},
		{"bloodyAD host with port", "bloodyAD --host 203.0.113.5:389 -d corp.local -u a -p b get children",
			[]Target{{TargetIP, "203.0.113.5", 389}}},
		{"bloodyAD -H", "bloodyAD -H dc01.corp.local -u a -p b get children", []Target{dc}},
		{"kerbrute dc and domain", "kerbrute userenum --dc 203.0.113.5 --domain corp.local users.txt",
			[]Target{{TargetIP, "203.0.113.5", 0}, {TargetDomain, "corp.local", 0}}},
		{"adidnsdump positional host", "adidnsdump -u corp.local/a -p pw dc01.corp.local", []Target{dc}},
		{"impacket dc-ip next to a principal", "impacket-secretsdump -dc-ip 203.0.113.5 'corp.local/a:pw@dc01.corp.local'",
			[]Target{{TargetIP, "203.0.113.5", 0}, dc}},
		{"impacket UNC share", "impacket-smbclient '//dc01.corp.local/C$'", []Target{dc}},
		{"rooted share form", "impacket-smbshare friend share", nil},
		{"nxc positional target", "nxc smb dc01.corp.local -u a -p b", []Target{dc}},
		{"nxc with an address", "nxc ldap 203.0.113.5 -u a -p b", []Target{{TargetIP, "203.0.113.5", 0}}},
		{"nxc --target", "nxc smb --target dc01.corp.local -u a -p b", []Target{dc}},
		{"behind a wrapper", "sudo nxc smb dc01.corp.local -u a", []Target{dc}},
		{"behind an assignment", "FOO=1 evil-winrm -i win01.corp.local", []Target{{TargetDomain, "win01.corp.local", 0}}},
		{"inside a pipeline", "certipy find -target dc01.corp.local | tee out.txt", []Target{dc}},
		{"the second command of a line", "mkdir -p out; evil-winrm -i win01.corp.local", []Target{{TargetDomain, "win01.corp.local", 0}}},
		{"quoted value", `evil-winrm -i "win01.corp.local"`, []Target{{TargetDomain, "win01.corp.local", 0}}},
	} {
		wantTargets(t, c.what, ExtractTargets("Bash", []byte(`{"command":`+quoteJSON(c.cmd)+`}`)), c.want...)
	}
}

// Values next to the flags that are no host stay untargeted: a thread count, a
// port, an account name, a switch. A program outside the table keeps the
// behavior it had.
func TestExtractTargetFlagsDoNotReadNonHosts(t *testing.T) {
	win := Target{TargetDomain, "win01.corp.local", 0}
	dc := Target{TargetDomain, "dc01.corp.local", 0}
	for _, c := range []struct {
		what string
		cmd  string
		want []Target
	}{
		{"thread count is no address", "nxc smb 203.0.113.5 -t 20", []Target{{TargetIP, "203.0.113.5", 0}}},
		{"switch after a target", "certipy find -target dc01.corp.local -json", []Target{dc}},
		{"port flag", "evil-winrm -i win01.corp.local -P 5986", []Target{win}},
		{"unknown program", "mytool -target dc01.corp.local", nil},
		{"-t is an account, not a host", "pywhisker --dc-ip 203.0.113.5 -a list -t svc_sql", []Target{{TargetIP, "203.0.113.5", 0}}},
		{"flag without a value", "ldapsearch -x -h", nil},
		{"password is no host", "bloodyAD --host 203.0.113.5 -u a -p s3cret.pw", []Target{{TargetIP, "203.0.113.5", 0}}},
	} {
		wantTargets(t, c.what, ExtractTargets("Bash", []byte(`{"command":`+quoteJSON(c.cmd)+`}`)), c.want...)
	}
}

// quoteJSON wraps a command in a JSON string literal.
func quoteJSON(s string) string {
	out := []byte{'"'}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\\':
			out = append(out, '\\', s[i])
		default:
			out = append(out, s[i])
		}
	}
	return string(append(out, '"'))
}
