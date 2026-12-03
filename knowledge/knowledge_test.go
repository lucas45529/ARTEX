package knowledge

import (
	"strings"
	"testing"
)

func load(t *testing.T) *Pack {
	t.Helper()
	p, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return p
}

func TestLoadSources(t *testing.T) {
	p := load(t)
	names := p.SourceNames()
	if len(names) != 3 {
		t.Fatalf("sources = %v, want attack, cwe, wstg", names)
	}
	want := map[string]int{"attack": 600, "wstg": 100, "cwe": 900}
	for _, name := range names {
		info, ok := p.SourceInfo(name)
		if !ok {
			t.Fatalf("SourceInfo(%q) missing", name)
		}
		if info.Entries < want[name] {
			t.Errorf("%s entries = %d, want at least %d", name, info.Entries, want[name])
		}
		if info.License == "" || info.SourceURL == "" || info.RetrievedAt == "" {
			t.Errorf("%s metadata incomplete: %+v", name, info)
		}
	}
}

func TestLookupExact(t *testing.T) {
	p := load(t)
	cases := []struct {
		source, id, name string
	}{
		{"attack", "T1190", "Exploit Public-Facing Application"},
		{"wstg", "WSTG-ATHN-01", "Default Credentials"},
		{"cwe", "CWE-79", "Improper Neutralization of Input During Web Page Generation"},
	}
	for _, c := range cases {
		e, ok := p.Lookup(c.source, c.id)
		if !ok {
			t.Fatalf("%s %s not found", c.source, c.id)
		}
		if e.Name != c.name {
			t.Errorf("%s name = %q, want %q", c.id, e.Name, c.name)
		}
		if e.URL == "" {
			t.Errorf("%s has no url", c.id)
		}
	}
}

func TestLookupIsCaseInsensitiveAndTrimmed(t *testing.T) {
	p := load(t)
	for _, id := range []string{"t1190", " T1190 ", "T1190"} {
		if _, ok := p.Lookup("ATTACK", id); !ok {
			t.Errorf("Lookup(ATTACK, %q) not found", id)
		}
	}
}

func TestSearchKeyword(t *testing.T) {
	p := load(t)
	matches, total, err := p.Search("wstg", "default credentials", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total == 0 || len(matches) == 0 {
		t.Fatal("no matches for default credentials")
	}
	if matches[0].ID != "WSTG-ATHN-01" {
		t.Errorf("first match = %s, want WSTG-ATHN-01", matches[0].ID)
	}
}

func TestSearchExactIDWins(t *testing.T) {
	p := load(t)
	matches, total, err := p.Search("cwe", "cwe-79", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 1 || len(matches) != 1 || matches[0].ID != "CWE-79" {
		t.Fatalf("matches=%v total=%d, want one CWE-79", matches, total)
	}
}

func TestSearchLimit(t *testing.T) {
	p := load(t)
	matches, total, err := p.Search("cwe", "data", 2)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("len(matches) = %d, want 2", len(matches))
	}
	if total <= 2 {
		t.Fatalf("total = %d, want more than the limit", total)
	}
	matches, _, err = p.Search("cwe", "data", 100)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(matches) > 20 {
		t.Fatalf("limit was not clamped: %d", len(matches))
	}
}

func TestSearchErrors(t *testing.T) {
	p := load(t)
	if _, _, err := p.Search("nope", "x", 5); err == nil || !strings.Contains(err.Error(), "unknown knowledge source") {
		t.Fatalf("unknown source error = %v", err)
	}
	if _, _, err := p.Search("attack", "  ", 5); err == nil || !strings.Contains(err.Error(), "query is required") {
		t.Fatalf("empty query error = %v", err)
	}
}

func TestEveryEntryHasNameAndURL(t *testing.T) {
	p := load(t)
	for _, name := range p.SourceNames() {
		for _, e := range p.sources[name].entries {
			if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Name) == "" {
				t.Fatalf("%s has an entry without id or name: %+v", name, e)
			}
			if strings.TrimSpace(e.URL) == "" {
				t.Fatalf("%s %s has no url", name, e.ID)
			}
		}
	}
}

func TestSearchRanksIDPrefixHigher(t *testing.T) {
	p, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Construct a small pack where one entry's ID has prefix "t105" and another
	// only mentions "t105" in its description, with an alphabetically earlier ID.
	// Without the lowerQuery fix, both get score 1 and "A000" sorts first.
	custom := &Pack{
		sources: map[string]*source{
			"attack": {
				entries: []Entry{
					{ID: "A000", Name: "Unrelated Alpha", Description: "mentions t105 in text"},
					{ID: "T1059", Name: "Command and Scripting Interpreter", Description: "shell execution"},
				},
				byID: map[string]int{"A000": 0, "T1059": 1},
			},
		},
		names: []string{"attack"},
	}
	_ = p
	got, total, err := custom.Search("attack", "T105", 5)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 2 || len(got) != 2 {
		t.Fatalf("got %d (total %d), want 2", len(got), total)
	}
	if got[0].ID != "T1059" {
		t.Fatalf("first match = %s, want T1059 ranked ahead of description-only match A000", got[0].ID)
	}
}

func TestSearchMultiTermPartialAndScoredRanking(t *testing.T) {
	custom := &Pack{
		sources: map[string]*source{
			"attack": {
				entries: []Entry{
					{ID: "A001", Name: "Unrelated Entry", Description: "mentions tokenalpha in description"},
					{ID: "A002", Name: "Tokenalpha Title Only", Description: "something else"},
					{ID: "A003", Name: "Unrelated Two", Description: "mentions tokenalpha and tokenbeta in description"},
					{ID: "A004", Name: "Tokenalpha Tokenbeta Title", Description: "partial title match"},
					{ID: "A005", Name: "Unrelated Three", Description: "contains tokenalpha tokenbeta tokengamma in description"},
					{ID: "A006", Name: "Tokenalpha Tokenbeta Tokengamma", Description: "full title match"},
				},
				byID: map[string]int{
					"A001": 0, "A002": 1, "A003": 2, "A004": 3, "A005": 4, "A006": 5,
				},
			},
		},
		names: []string{"attack"},
	}

	got, total, err := custom.Search("attack", "tokenalpha tokenbeta tokengamma", 10)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 6 || len(got) != 6 {
		t.Fatalf("got %d (total %d), want 6", len(got), total)
	}
	wantOrder := []string{"A006", "A005", "A004", "A003", "A002", "A001"}
	for i, wantID := range wantOrder {
		if got[i].ID != wantID {
			gotIDs := make([]string, len(got))
			for j := range got {
				gotIDs[j] = got[j].ID
			}
			t.Fatalf("rank order = %v, want %v", gotIDs, wantOrder)
		}
	}

	// Natural query with one mismatched word on the embedded pack must still return relevant hits.
	p := load(t)
	matches, total, err := p.Search("attack", "exploit public nonexistentword", 5)
	if err != nil {
		t.Fatalf("Search embedded: %v", err)
	}
	if total == 0 || len(matches) == 0 {
		t.Fatal("expected matches for natural query with one mismatched word, got 0")
	}
	if matches[0].ID != "T1190" {
		t.Errorf("first match = %s, want T1190", matches[0].ID)
	}
}

func TestSearchAllAndEmptySource(t *testing.T) {
	p := load(t)

	for _, src := range []string{"all", " ALL ", ""} {
		matches, total, err := p.Search(src, "injection", 20)
		if err != nil {
			t.Fatalf("Search(%q, injection): %v", src, err)
		}
		if total == 0 || len(matches) == 0 {
			t.Fatalf("Search(%q, injection) returned 0 matches", src)
		}
		seenPrefix := map[string]bool{}
		for _, m := range matches {
			switch {
			case strings.HasPrefix(m.ID, "CWE-"):
				seenPrefix["cwe"] = true
			case strings.HasPrefix(m.ID, "WSTG-"):
				seenPrefix["wstg"] = true
			case strings.HasPrefix(m.ID, "T"):
				seenPrefix["attack"] = true
			}
		}
		if len(seenPrefix) < 2 {
			t.Errorf("Search(%q, injection) only matched %v, want entries from multiple sources", src, seenPrefix)
		}

		// Exact ID lookup should also resolve across all sources.
		exact, exactTotal, err := p.Search(src, "WSTG-ATHN-01", 5)
		if err != nil || exactTotal != 1 || len(exact) != 1 || exact[0].ID != "WSTG-ATHN-01" {
			t.Fatalf("Search(%q, WSTG-ATHN-01) = (%v, %d, %v), want 1 WSTG-ATHN-01", src, exact, exactTotal, err)
		}
	}

	if _, _, err := p.Search("all", "   ", 5); err == nil || !strings.Contains(err.Error(), "query is required") {
		t.Fatalf("empty query error = %v, want query is required", err)
	}
}
