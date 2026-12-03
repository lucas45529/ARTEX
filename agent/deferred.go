package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// deferredSystem builds an agent's system-prompt segments and cache boundary from
// its DeferredInfo. When globally-available MCP tools are present, their names + a
// "prefer core tools" instruction render into a <available-deferred-tools> block
// placed as the LAST system-prompt segment, with DynamicBoundary set so the whole
// (session-fixed) system prompt — including the block — is cached (design doc
// §2.1 / C1). Skill-gated MCP names are NOT in this block; they surface when their
// skill loads. Returns a single plain segment + boundary 0 when there is no global
// block to add.
func deferredSystem(sysText string, def DeferredInfo) (system []string, boundary int) {
	sysText += def.FindingGuidance + def.SkillIndex
	block := actool.RenderDeferredToolsBlock(def.GlobalNames)
	if block == "" {
		if sysText == "" {
			return []string{sysText}, 0
		}
		return []string{sysText}, 1
	}
	system = []string{sysText, block}
	boundary = len(system) // b >= len → whole system prompt cached (SDK guard)
	return system, boundary
}

// skillIndexMax bounds the names-only skill index. Skills are meant to be few and
// short-named; the bound only exists so an agent with a hundred skills cannot push
// its own instructions out of the prompt.
const (
	skillIndexMax = 1200

	// SkillListingMaxBytes matches Norma's maxSkillListingChars (8,000) so skill
	// ranking keeps the highest-value skills inside the full-description window.
	SkillListingMaxBytes = 8000
	skillDescClipBytes   = 120

	// DeferSecondaryToolsEnv controls deferring secondary worker built-in and
	// domain tools into Norma's SearchExtraTools/ExecuteExtraTool flow. Default
	// ON; "0", "false", "off", or "no" opts out.
	DeferSecondaryToolsEnv = "ARTEX_DEFER_SECONDARY_TOOLS"
)

var secondaryWorkerTools = []string{
	"LS",
	"TodoWrite",
	"WebFetch",
	"get_worker_trace",
	"ingest_bbot",
	"ingest_scan_output",
	"knowledge_lookup",
	"lease_status",
	"red_race",
	"search_all_worker_traces",
	"shell_close",
	"shell_list",
	"shell_open",
	"shell_read",
	"shell_send",
	"sleep",
	"wait_for_lease",
}

var secondaryPlannerTools = []string{
	"Edit",
	"Glob",
	"Grep",
	"LS",
	"MultiEdit",
	"Write",
	"add_company_scope",
	"expand_digest",
	"get_worker_trace",
	"knowledge_lookup",
	"list_companies",
	"search_all_worker_traces",
	"wait_for_lease",
}

// DeferSecondaryToolsEnabled reports whether secondary worker/planner tools should
// be deferred from the eager tool schema list (default true).
func DeferSecondaryToolsEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(DeferSecondaryToolsEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// SecondaryWorkerToolNames returns a sorted copy of the secondary worker tool
// names deferred when DeferSecondaryToolsEnabled() is true.
func SecondaryWorkerToolNames() []string {
	out := make([]string, len(secondaryWorkerTools))
	copy(out, secondaryWorkerTools)
	return out
}

// SecondaryPlannerToolNames returns a sorted copy of the secondary planner tool
// names deferred when DeferSecondaryToolsEnabled() is true.
func SecondaryPlannerToolNames() []string {
	out := make([]string, len(secondaryPlannerTools))
	copy(out, secondaryPlannerTools)
	return out
}

// SkillInfo carries the metadata needed to rank skills against a task/intent
// query and resolve minor skill-name variations.
type SkillInfo struct {
	Name        string
	Description string
	WhenToUse   string
	Dir         string
}

// ToolQueryFrom reads the retrieval query attached via WithToolQuery (empty if unset).
func ToolQueryFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	q, _ := ctx.Value(toolQueryKey{}).(string)
	return q
}

var corePentestSkills = map[string]bool{
	"api-recon":               true,
	"api-security":            true,
	"bbot-recon":              true,
	"third-party-code-review": true,
}

func isCorePentestSkill(s SkillInfo) bool {
	if n := normalizeSkillHyphen(s.Name); n != "" && corePentestSkills[n] {
		return true
	}
	if d := normalizeSkillHyphen(s.Dir); d != "" && corePentestSkills[d] {
		return true
	}
	return false
}

func skillListingBytes(s SkillInfo) int {
	desc := s.Description
	if desc == "" {
		desc = s.WhenToUse
	}
	if desc == "" {
		return len("\n- ") + len(s.Name)
	}
	descLen := len(desc)
	if descLen > skillDescClipBytes {
		descLen = skillDescClipBytes + len("…")
	}
	return len("\n- ") + len(s.Name) + len(": ") + descLen
}

// RankSkillsForQuery orders skills so the most relevant skills for query and
// core pentest skills stay inside the front maxBytes window (instead of letting
// trailing skills silently drop to name-only or fall out of SkillIndexBlock).
// All input skills are preserved in the returned slice so none become uncallable.
func RankSkillsForQuery(skills []SkillInfo, query string, maxBytes int) []SkillInfo {
	if len(skills) == 0 {
		return nil
	}
	scores := scoreSkillsBM25(skills, query)

	type candidate struct {
		info   SkillInfo
		score  float64
		isCore bool
		bytes  int
	}
	var matched, coreUnmatched, rest []candidate
	for i, s := range skills {
		c := candidate{
			info:   s,
			score:  scores[i],
			isCore: isCorePentestSkill(s),
			bytes:  skillListingBytes(s),
		}
		switch {
		case c.score > 0:
			matched = append(matched, c)
		case c.isCore:
			coreUnmatched = append(coreUnmatched, c)
		default:
			rest = append(rest, c)
		}
	}

	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].score != matched[j].score {
			return matched[i].score > matched[j].score
		}
		if matched[i].isCore != matched[j].isCore {
			return matched[i].isCore
		}
		if matched[i].info.Name != matched[j].info.Name {
			return matched[i].info.Name < matched[j].info.Name
		}
		return matched[i].info.Dir < matched[j].info.Dir
	})
	sortByName := func(cs []candidate) {
		sort.SliceStable(cs, func(i, j int) bool {
			if cs[i].info.Name != cs[j].info.Name {
				return cs[i].info.Name < cs[j].info.Name
			}
			return cs[i].info.Dir < cs[j].info.Dir
		})
	}
	sortByName(coreUnmatched)
	sortByName(rest)

	if maxBytes <= 0 {
		out := make([]SkillInfo, 0, len(skills))
		for _, c := range matched {
			out = append(out, c.info)
		}
		for _, c := range coreUnmatched {
			out = append(out, c.info)
		}
		for _, c := range rest {
			out = append(out, c.info)
		}
		return out
	}

	coreBytes := 0
	for _, c := range coreUnmatched {
		coreBytes += c.bytes
	}
	coreReserve := coreBytes
	if half := maxBytes / 2; coreReserve > half {
		coreReserve = half
	}
	matchedBudget := maxBytes - coreReserve

	used := 0
	var front, matchedOverflow, coreOverflow, restOverflow []SkillInfo

	// Reserve space for core pentest skills while keeping top query matches first.
	for _, c := range matched {
		if used+c.bytes <= matchedBudget {
			front = append(front, c.info)
			used += c.bytes
		} else {
			matchedOverflow = append(matchedOverflow, c.info)
		}
	}
	for _, c := range coreUnmatched {
		if used+c.bytes <= maxBytes {
			front = append(front, c.info)
			used += c.bytes
		} else {
			coreOverflow = append(coreOverflow, c.info)
		}
	}
	// Fill any leftover budget with remaining query matches, then general skills.
	var stillMatchedOverflow []SkillInfo
	for _, s := range matchedOverflow {
		b := skillListingBytes(s)
		if used+b <= maxBytes {
			front = append(front, s)
			used += b
		} else {
			stillMatchedOverflow = append(stillMatchedOverflow, s)
		}
	}
	for _, c := range rest {
		if used+c.bytes <= maxBytes {
			front = append(front, c.info)
			used += c.bytes
		} else {
			restOverflow = append(restOverflow, c.info)
		}
	}

	out := make([]SkillInfo, 0, len(skills))
	out = append(out, front...)
	out = append(out, stillMatchedOverflow...)
	out = append(out, coreOverflow...)
	out = append(out, restOverflow...)
	return out
}

var apiReconExploitPrefixes = []string{
	"sqli",
	"sql",
	"xxe",
	"ssrf",
	"jwt",
	"idor",
	"bola",
	"lfi",
	"rfi",
	"ssti",
	"rce",
	"command",
	"cmdi",
	"deserial",
	"upload",
	"graphql",
	"nosql",
	"csrf",
	"xsrf",
	"xss",
	"prototype",
	"race",
	"zip",
	"traversal",
	"injection",
	"smuggling",
	"crlf",
	"unzip",
	"auth",
	"bypass",
	"privilege",
	"escalation",
	"privesc",
	"bac",
	"oauth",
	"cors",
	"redirect",
	"takeover",
	"mass",
}

var apiReconDiscoveryTokens = map[string]bool{
	"recon":       true,
	"discover":    true,
	"discovery":   true,
	"enumerate":   true,
	"enumeration": true,
	"enum":        true,
	"harvest":     true,
	"inventory":   true,
	"surface":     true,
	"routes":      true,
	"endpoints":   true,
	"crawl":       true,
	"spider":      true,
	"sitemap":     true,
	"wordlist":    true,
	"openapi":     true,
	"swagger":     true,
}

func isAPIReconSkill(s SkillInfo) bool {
	if normalizeSkillHyphen(s.Name) == "api-recon" {
		return true
	}
	if normalizeSkillHyphen(s.Dir) == "api-recon" {
		return true
	}
	if s.Dir != "" && normalizeSkillHyphen(filepath.Base(s.Dir)) == "api-recon" {
		return true
	}
	return false
}

func allowAPIReconMatch(query string) bool {
	lower := strings.ToLower(query)
	if strings.Contains(normalizeSkillHyphen(query), "api-recon") ||
		strings.Contains(lower, "frontend harvest") ||
		strings.Contains(lower, "endpoint inventory") {
		return true
	}
	tokens := tokenize(query)
	hasDiscovery := false
	for _, tok := range tokens {
		for _, p := range apiReconExploitPrefixes {
			if tok == p || strings.HasPrefix(tok, p) {
				return false
			}
		}
		if apiReconDiscoveryTokens[tok] {
			hasDiscovery = true
		}
	}
	return hasDiscovery
}

// MatchSkillsForQuery returns up to maxCount skills whose BM25 score against
// query is strictly positive, sorted deterministically. Unlike RankSkillsForQuery,
// zero-score skills are never padded in, and "api-recon" is excluded unless the
// query explicitly asks for broad surface/API/frontend route discovery without
// targeted exploit intent (or explicitly names api-recon / frontend harvest /
// endpoint inventory).
func MatchSkillsForQuery(skills []SkillInfo, query string, maxCount int) []SkillInfo {
	if len(skills) == 0 || maxCount <= 0 {
		return nil
	}
	scores := scoreSkillsBM25(skills, query)
	allowAPIRecon := allowAPIReconMatch(query)

	type match struct {
		info   SkillInfo
		score  float64
		isCore bool
	}
	var matched []match
	for i, s := range skills {
		if scores[i] <= 0 {
			continue
		}
		if isAPIReconSkill(s) && !allowAPIRecon {
			continue
		}
		matched = append(matched, match{
			info:   s,
			score:  scores[i],
			isCore: isCorePentestSkill(s),
		})
	}
	if len(matched) == 0 {
		return nil
	}
	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].score != matched[j].score {
			return matched[i].score > matched[j].score
		}
		if matched[i].isCore != matched[j].isCore {
			return matched[i].isCore
		}
		if matched[i].info.Name != matched[j].info.Name {
			return matched[i].info.Name < matched[j].info.Name
		}
		return matched[i].info.Dir < matched[j].info.Dir
	})
	if len(matched) > maxCount {
		matched = matched[:maxCount]
	}
	out := make([]SkillInfo, len(matched))
	for i, m := range matched {
		out[i] = m.info
	}
	return out
}

func scoreSkillsBM25(skills []SkillInfo, query string) []float64 {
	scores := make([]float64, len(skills))
	qTokens := tokenize(query)
	if len(qTokens) == 0 || len(skills) == 0 {
		return scores
	}

	const k1, b = 1.2, 0.75
	docs := make([]map[string]int, len(skills))
	nameTokenSets := make([]map[string]bool, len(skills))
	lens := make([]float64, len(skills))
	df := map[string]int{}
	var total float64

	for i, s := range skills {
		desc := s.Description
		if desc == "" {
			desc = s.WhenToUse
		}
		nameSet := map[string]bool{}
		for _, w := range tokenize(s.Name + " " + s.Dir) {
			nameSet[w] = true
		}
		nameTokenSets[i] = nameSet

		// Weight name/dir tokens twice so explicit skill-name matches outrank
		// incidental mentions in another skill's description.
		text := s.Name + " " + s.Name + " " + s.Dir + " " + desc
		tf := map[string]int{}
		for _, w := range tokenize(text) {
			tf[w]++
			lens[i]++
		}
		for w := range tf {
			df[w]++
		}
		docs[i] = tf
		total += lens[i]
	}

	n := float64(len(skills))
	avg := math.Max(total/math.Max(n, 1), 1)
	seen := map[string]bool{}
	for _, q := range qTokens {
		if seen[q] || df[q] == 0 {
			continue
		}
		seen[q] = true
		idf := math.Log(1 + (n-float64(df[q])+0.5)/(float64(df[q])+0.5))
		for i, tf := range docs {
			if f := float64(tf[q]); f > 0 {
				scores[i] += idf * f * (k1 + 1) / (f + k1*(1-b+b*lens[i]/avg))
				if nameTokenSets[i][q] {
					scores[i] += 0.5 * idf
				}
			}
		}
	}
	return scores
}

// ResolveSkill resolves a requested skill name against candidates using exact
// match first, then case-insensitive, then hyphen/underscore/space-normalized
// fallback across Name and Dir.
func ResolveSkill(query string, candidates []SkillInfo) (SkillInfo, bool) {
	q := strings.TrimSpace(query)
	if q == "" || len(candidates) == 0 {
		return SkillInfo{}, false
	}
	for _, c := range candidates {
		if c.Name == q {
			return c, true
		}
	}
	for _, c := range candidates {
		if c.Dir != "" && c.Dir == q {
			return c, true
		}
	}
	for _, c := range candidates {
		if strings.EqualFold(c.Name, q) {
			return c, true
		}
	}
	for _, c := range candidates {
		if c.Dir != "" && strings.EqualFold(c.Dir, q) {
			return c, true
		}
	}
	if qHyphen := normalizeSkillHyphen(q); qHyphen != "" {
		for _, c := range candidates {
			if normalizeSkillHyphen(c.Name) == qHyphen {
				return c, true
			}
		}
		for _, c := range candidates {
			if c.Dir != "" && normalizeSkillHyphen(c.Dir) == qHyphen {
				return c, true
			}
		}
	}
	if qCompact := normalizeSkillCompact(q); qCompact != "" {
		for _, c := range candidates {
			if normalizeSkillCompact(c.Name) == qCompact {
				return c, true
			}
		}
		for _, c := range candidates {
			if c.Dir != "" && normalizeSkillCompact(c.Dir) == qCompact {
				return c, true
			}
		}
	}
	return SkillInfo{}, false
}

func normalizeSkillHyphen(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSep := true
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if r == '-' || r == '_' || unicode.IsSpace(r) {
			if !lastSep {
				b.WriteByte('-')
				lastSep = true
			}
			continue
		}
		b.WriteRune(r)
		lastSep = false
	}
	return strings.TrimSuffix(b.String(), "-")
}

func normalizeSkillCompact(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if r == '-' || r == '_' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SkillIndexBlock renders the agent's skills as a system-prompt block, sorted
// alphabetically.
//
// The Skill tool's own description already carries the listing, but a description is
// only read once the model decides to open the tool: on a live run with 36 skills
// assigned, the agent called Skill zero times across 485 trace records while the
// listing sat unread in one tool description — a system prompt is what every turn
// looks at. Names-only keeps it to a few hundred bytes instead of duplicating the
// descriptions. Returns "" for an agent without skills, so its prompt is unchanged.
func SkillIndexBlock(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	return renderSkillIndexBlock(sorted)
}

// SkillIndexBlockRanked renders the agent's skills as a system-prompt block while
// preserving the caller's ranked order so the most relevant skills stay within
// the 1,200-byte index cap.
func SkillIndexBlockRanked(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return renderSkillIndexBlock(names)
}

// RecommendedSkillsBlock renders up to maxCount query-ranked skills for the
// dynamic system tail (after DynamicBoundary), keeping System[0] and the Skill
// tool schema byte-identical across sibling intents.
func RecommendedSkillsBlock(ranked []SkillInfo, maxCount int) string {
	if len(ranked) == 0 || maxCount <= 0 {
		return ""
	}
	if len(ranked) > maxCount {
		ranked = ranked[:maxCount]
	}
	var b strings.Builder
	b.WriteString("**Relevant skills for this step** — if applicable, load via `Skill {\"name\": \"<skill>\"}`:\n")
	for _, s := range ranked {
		desc := strings.TrimSpace(s.Description)
		if desc == "" {
			desc = strings.TrimSpace(s.WhenToUse)
		}
		if len(desc) > 200 {
			cut := 200
			for cut > 0 && !utf8.RuneStart(desc[cut]) {
				cut--
			}
			desc = strings.TrimSpace(desc[:cut]) + "…"
		}
		if desc != "" {
			b.WriteString("- " + s.Name + ": " + desc + "\n")
		} else {
			b.WriteString("- " + s.Name + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderSkillIndexBlock(names []string) string {
	var b strings.Builder
	shown := 0
	for _, n := range names {
		sep := 0
		if shown > 0 {
			sep = 2 // ", "
		}
		if b.Len()+sep+len(n) > skillIndexMax {
			break
		}
		if shown > 0 {
			b.WriteString(", ")
		}
		b.WriteString(n)
		shown++
	}
	tail := ""
	if hidden := len(names) - shown; hidden > 0 {
		tail = fmt.Sprintf(" (+%d more, all listed in the Skill tool)", hidden)
	}
	return "\n\n**Skills available to you** — before hunting a class of weakness, invoke the matching skill with the Skill tool (`Skill {\"name\": \"<skill>\"}`) and follow its phases; where the skill and your own plan disagree, the skill wins.\n" +
		b.String() + tail
}

// seedUnlockFromHistory replays prior Skill() invocations in the conversation so
// their skill-gated MCPs are re-unlocked on a resumed session (design doc C2). The
// main agent builds a fresh session each turn; its in-memory unlock set would
// otherwise reset, leaving the model able to see a skill-revealed tool name yet
// unable to call it. No-op when unlockSkill is nil (no deferred tools).
func seedUnlockFromHistory(msgs []llm.Message, unlockSkill func(string)) {
	if unlockSkill == nil {
		return
	}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlockSkill(in.Name)
			}
		}
	}
}
