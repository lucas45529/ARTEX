package server

import "testing"

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess http://juiceshop:3000, then report.", "http", "juiceshop", 3000},
		{"Assess http://juiceshop:3000.", "http", "juiceshop", 3000},
		{"Scope: http://juiceshop:3000; nothing else", "http", "juiceshop", 3000},
		{"The lab (http://juiceshop:3000) is ours", "http", "juiceshop", 3000},
		{"Test https://app.example.com:8080, only the API", "https", "app.example.com", 8080},
		{"Target is https://example.com.", "https", "example.com", 443},
		{"Start at https://example.com/login?next=/a, then pivot", "https", "example.com", 443},
		{"http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Assess http://juiceshop.", "http", "juiceshop", 80},
		{"Assess http://10.0.0.5.", "http", "10.0.0.5", 80},
		{"Assess http://juiceshop:3000。", "http", "juiceshop", 3000},
		{"Assess “http://juiceshop:3000”", "http", "juiceshop", 3000},
		{"See https://en.wikipedia.org/wiki/Foo_(bar).", "https", "en.wikipedia.org", 443},
		{"(https://en.wikipedia.org/wiki/Foo_(bar))", "https", "en.wikipedia.org", 443},
		{"http://[::1]", "http", "::1", 80},
		{"http://[::1]:8080", "http", "::1", 8080},
		{"Assess http://[fd00::10].", "http", "fd00::10", 80},
		{"[http://[::1]:8080]", "http", "::1", 8080},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

// A file name has the shape of a domain. It is not the target, and a host that
// follows it still is.
func TestParseTargetSkipsFileNames(t *testing.T) {
	for _, text := range []string{
		"Bildschirmfoto 2026-12-01 um 16.15.56.png",
		"see uploads/16.15.56.png",
		"Screenshot 16.15.56.PNG attached",
		"read report.final.pdf first",
		"archive.tar.gz",
		"open /app/data/tasks/7/main/uploads/readme.md",
		"open ./notes/readme.md",
		`C:\Users\qa\notes.md`,
		"the capture is in traffic.2026.pcap and in the har file session.one.har",
		"no host in here",
	} {
		if scheme, host, port, ok := parseTarget(text); ok {
			t.Errorf("parseTarget(%q) = %q, %q, %d: a file name was taken for a host", text, scheme, host, port)
		}
	}

	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		// A host after a file name.
		{"siehe 16.15.56.png, Ziel example.com", "https", "example.com", 443},
		{"uploads/shot.one.png shows app.example.org:8443", "https", "app.example.org", 8443},
		{"16.15.56.png and report.pdf for shop.example.net:8080", "http", "shop.example.net", 8080},
		{"scan foo.io, the notes are in bar.txt", "https", "foo.io", 443},
		{"16.15.56.png http://juiceshop:3000", "http", "juiceshop", 3000},
		{"shot.png of 10.0.0.5:8443", "https", "10.0.0.5", 8443},
		// Hosts as before.
		{"example.com", "https", "example.com", 443},
		{"Test Example.COM please", "https", "example.com", 443},
		{"app.example.com:8080", "http", "app.example.com", 8080},
		{"app.example.com:8443", "https", "app.example.com", 8443},
		{"10.0.0.5:8443", "https", "10.0.0.5", 8443},
		{"10.0.0.5", "http", "10.0.0.5", 80},
		{"check example.md", "https", "example.md", 443},
		{"check tools.example.zip", "https", "tools.example.zip", 443},
		{"//cdn.example.com/x", "https", "cdn.example.com", 443},
		{"ftp://files.example.com/a.tar.gz", "https", "files.example.com", 443},
		{"example.com/readme.md", "https", "example.com", 443},
		{"mail admin@corp.example.com", "https", "corp.example.com", 443},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}
