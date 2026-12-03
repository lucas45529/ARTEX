package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// findingFingerprintMatch is a deterministic duplicate hit against an already
// registered finding (#473), complementing the advisory LLM triage pass.
type findingFingerprintMatch struct {
	FindingID   int64
	NodeID      int64
	Fingerprint string
}

var (
	fpMethodURLRe   = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+["'\x60]?(https?://[^\s"'<>\]\)\x60]+)["'\x60]?`)
	fpURLRe         = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)\x60]+`)
	fpMethodPathRe  = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+["'\x60]?(/[^\s"'<>\]\)\x60]+)["'\x60]?`)
	fpBarePathRe    = regexp.MustCompile(`(?:^|[\s(\["'\x60])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)
	fpParamRe       = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`)
	fpNonAlnumRe    = regexp.MustCompile(`[^a-z0-9]+`)
	fpCWERe         = regexp.MustCompile(`\bcwe_?(\d+)\b`)
	fpClauseSplitRe = regexp.MustCompile(`(?:\r?\n|;\s*|\.\s+|,\s+)`)
	fpKeyValueRe    = regexp.MustCompile(`\b[a-zA-Z_][a-zA-Z0-9_.-]*=[^\s,;'"\)\]]+`)
	fpAdminGoalRe   = regexp.MustCompile(`(?i)\b(?:become|gain|obtain|grant|assign|set|escalat\w*\s+to|elevat\w*\s+to|promot\w*\s+to|to|into)\s+(?:an?\s+)?admin(?:istrator)?(?:\s+(?:role|privileges?|access|account))?\b`)

	fpAuthUnauthRe = regexp.MustCompile(`(?i)\b(?:unauthenticated|unauth|without\s+auth(?:entication)?|no\s+auth(?:entication)?|missing\s+auth(?:entication)?|anonymous(?:\s+user)?|without\s+(?:a\s+)?(?:session|token|jwt|cookie|cookies|login)|no\s+(?:session|token|jwt|cookie|cookies)|not\s+authenticated|not\s+logged\s+in|publicly\s+accessible|pre-?auth)\b`)
	fpAuthUserRe   = regexp.MustCompile(`(?i)\b(?:non-?admin(?:\s+user)?|not\s+(?:an?\s+)?admin|regular\s+user|standard\s+user|normal\s+user|basic\s+user|low-?privilege(?:d)?(?:\s+user)?|unprivileged\s+user|authenticated\s+(?:as\s+(?:a\s+)?)?user|logged[\s-]+in\s+as\s+(?:a\s+)?(?:regular\s+|standard\s+|normal\s+)?user|as\s+(?:a\s+)?(?:regular\s+|standard\s+|normal\s+)?user|user\s+(?:role|session|token|jwt|account|context|privileges?)|customer\s+(?:account|role|user)|authenticated\s+only)\b`)
	fpAuthAdminRe  = regexp.MustCompile(`(?i)\b(?:as\s+(?:an?\s+)?admin(?:istrator)?|authenticated\s+as\s+(?:an?\s+)?admin(?:istrator)?|logged[\s-]+in\s+as\s+(?:an?\s+)?admin(?:istrator)?|with\s+admin(?:istrator)?\s+(?:privileges?|role|access|session|token|jwt|credentials?)|admin(?:istrator)?\s+(?:user|account|role|session|token|jwt|privileges?|context|credentials?)|privileged\s+(?:user|account)|superuser)\b`)

	fpPreambleRe = regexp.MustCompile(`(?i)\b(?:after\s+(?:log(?:ging)?\s*in|authenticating|auth|signing\s*in)|once\s+(?:logged\s*in|authenticated)|first\s+(?:log\s*in|login|authenticate)|log(?:ged|ging)?\s*in\s+(?:via|at|to|through|using)|authenticat(?:e|ed|ing)\s+(?:via|at|to|through|using)|sign(?:ing|ed)?\s*in\s+(?:via|at|to)|obtain(?:ed|ing)?\s+(?:a\s+)?(?:token|jwt|session|cookie)|get\s+(?:a\s+)?(?:token|jwt|session)|fetch(?:ing|ed)?\s+(?:a\s+)?(?:token|jwt|session)|acquir(?:e|ed|ing)\s+(?:a\s+)?(?:token|jwt|session)|starting\s+(?:from|at)|navigat(?:e|ed|ing)\s+from|redirected\s+from|prerequisite|precondition|setup\s*:|step\s+1\b)`)
	fpVulnHintRe = regexp.MustCompile(`(?i)\b(?:vulnerable|injectable|sqli|sql\s+injection|nosqli?|nosql\s+injection|xss|cross-site\s+scripting|idor|bola|ssrf|ssti|template\s+injection|rce|command\s+injection|auth\s+bypass|file\s+upload|open\s+redirect|race\s+condition|deserialization|prototype\s+pollution|sensitive\s+data|information\s+disclosure|mass\s+assignment|exploited|exploitable|leaks?|dumps?|exposes?|bypasses?|unauthorized|returns?\s+another|tamper(?:ing|ed)?)\b`)
	fpUUIDSegRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	fpHexIDSegRe = regexp.MustCompile(`^[0-9a-f]{16,}$`)
)

// FindingFingerprint returns a deterministic SHA-256 fingerprint for a finding
// from its normalized vulnerability class/CWE, canonical asset IDs or host,
// prioritized affected endpoint (with method and parameter names), and
// privilege/auth context (#473).
//
// If any of the three core axes (vulnClass, assetKey, endpointKey) cannot be
// extracted unambiguously, it returns "" so callers fall through to LLM triage /
// normal registration without false collisions.
func FindingFingerprint(in db.RecordFindingInput) string {
	vulnClass := normalizeVulnClass(in.VulnClass)
	if vulnClass == "" {
		return ""
	}
	endpointKey, selectedHost := canonicalFindingEndpointKey(in.Name, in.Summary, in.Evidence)
	if endpointKey == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	assetKey := canonicalFindingAssetKey(in.AssetIDs, selectedHost, corpus)
	if assetKey == "" {
		return ""
	}
	authContext := canonicalAuthContext(in.Name, in.Summary, in.Evidence)
	h := sha256.Sum256([]byte(vulnClass + "\x00" + assetKey + "\x00" + endpointKey + "\x00" + authContext))
	return "fp:" + hex.EncodeToString(h[:16])
}

func normalizeFingerprintToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	s = fpNonAlnumRe.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

var vulnClassExactAliases = map[string]string{
	"sqli":                              "sqli",
	"sql_injection":                     "sqli",
	"cwe_89":                            "sqli",
	"idor":                              "idor",
	"bola":                              "idor",
	"insecure_direct_object_reference":  "idor",
	"insecure_direct_object_references": "idor",
	"broken_object_level_authorization": "idor",
	"cwe_639":                           "idor",
	"xss":                               "xss",
	"cross_site_scripting":              "xss",
	"cwe_79":                            "xss",
	"ssrf":                              "ssrf",
	"server_side_request_forgery":       "ssrf",
	"cwe_918":                           "ssrf",
	"jwt":                               "jwt",
	"json_web_token":                    "jwt",
	"cwe_345":                           "jwt",
	"cwe_347":                           "jwt",
	"mass_assignment":                   "mass_assignment",
	"bopla":                             "mass_assignment",
	"broken_object_property_level_authorization": "mass_assignment",
	"cwe_915":                            "mass_assignment",
	"csrf":                               "csrf",
	"cross_site_request_forgery":         "csrf",
	"cwe_352":                            "csrf",
	"xxe":                                "xxe",
	"xml_external_entity":                "xxe",
	"cwe_611":                            "xxe",
	"path_traversal":                     "path_traversal",
	"directory_traversal":                "path_traversal",
	"cwe_22":                             "path_traversal",
	"ssti":                               "ssti",
	"server_side_template_injection":     "ssti",
	"template_injection":                 "ssti",
	"cwe_1336":                           "ssti",
	"rce":                                "rce",
	"remote_code_execution":              "rce",
	"command_injection":                  "rce",
	"os_command_injection":               "rce",
	"cmdi":                               "rce",
	"code_injection":                     "rce",
	"remote_command_execution":           "rce",
	"cwe_78":                             "rce",
	"cwe_94":                             "rce",
	"nosqli":                             "nosqli",
	"nosql":                              "nosqli",
	"nosql_injection":                    "nosqli",
	"cwe_943":                            "nosqli",
	"auth_bypass":                        "auth_bypass",
	"authentication_bypass":              "auth_bypass",
	"improper_authentication":            "auth_bypass",
	"broken_authentication":              "auth_bypass",
	"cwe_287":                            "auth_bypass",
	"sensitive_data_exposure":            "sensitive_data_exposure",
	"information_disclosure":             "sensitive_data_exposure",
	"info_disclosure":                    "sensitive_data_exposure",
	"data_exposure":                      "sensitive_data_exposure",
	"exposure_of_sensitive_information":  "sensitive_data_exposure",
	"cwe_200":                            "sensitive_data_exposure",
	"file_upload":                        "file_upload",
	"unrestricted_file_upload":           "file_upload",
	"arbitrary_file_upload":              "file_upload",
	"malicious_file_upload":              "file_upload",
	"cwe_434":                            "file_upload",
	"open_redirect":                      "open_redirect",
	"url_redirection":                    "open_redirect",
	"unvalidated_redirect":               "open_redirect",
	"unvalidated_redirects_and_forwards": "open_redirect",
	"cwe_601":                            "open_redirect",
	"race_condition":                     "race_condition",
	"toctou":                             "race_condition",
	"concurrent_execution":               "race_condition",
	"cwe_362":                            "race_condition",
	"deserialization":                    "deserialization",
	"insecure_deserialization":           "deserialization",
	"deserialization_of_untrusted_data":  "deserialization",
	"cwe_502":                            "deserialization",
	"prototype_pollution":                "prototype_pollution",
	"cwe_1321":                           "prototype_pollution",
}

var cweToVulnClass = map[string]string{
	"89":   "sqli",
	"639":  "idor",
	"79":   "xss",
	"918":  "ssrf",
	"345":  "jwt",
	"347":  "jwt",
	"915":  "mass_assignment",
	"352":  "csrf",
	"611":  "xxe",
	"22":   "path_traversal",
	"1336": "ssti",
	"78":   "rce",
	"94":   "rce",
	"943":  "nosqli",
	"287":  "auth_bypass",
	"200":  "sensitive_data_exposure",
	"434":  "file_upload",
	"601":  "open_redirect",
	"362":  "race_condition",
	"502":  "deserialization",
	"1321": "prototype_pollution",
}

func normalizeVulnClass(s string) string {
	tok := normalizeFingerprintToken(s)
	if tok == "" {
		return ""
	}
	if canon, ok := vulnClassExactAliases[tok]; ok {
		return canon
	}
	for _, m := range fpCWERe.FindAllStringSubmatch(tok, -1) {
		if len(m) == 2 {
			if canon, ok := cweToVulnClass[m[1]]; ok {
				return canon
			}
		}
	}
	padded := "_" + tok + "_"
	// Keep NoSQL injection distinct from SQLi.
	if strings.Contains(padded, "_nosql_") || strings.Contains(padded, "_nosqli_") || strings.Contains(padded, "_nosql_injection_") {
		return "nosqli"
	}
	switch {
	case strings.Contains(padded, "_sqli_") || strings.Contains(padded, "_sql_injection_"):
		return "sqli"
	case strings.Contains(padded, "_idor_") || strings.Contains(padded, "_bola_") ||
		strings.Contains(padded, "_broken_object_level_authorization_") ||
		strings.Contains(padded, "_insecure_direct_object_reference_") ||
		strings.Contains(padded, "_insecure_direct_object_references_"):
		return "idor"
	case strings.Contains(padded, "_xss_") || strings.Contains(padded, "_cross_site_scripting_"):
		return "xss"
	case strings.Contains(padded, "_ssrf_") || strings.Contains(padded, "_server_side_request_forgery_"):
		return "ssrf"
	case strings.Contains(padded, "_jwt_") || strings.Contains(padded, "_json_web_token_"):
		return "jwt"
	case strings.Contains(padded, "_mass_assignment_") || strings.Contains(padded, "_bopla_") ||
		strings.Contains(padded, "_broken_object_property_level_authorization_"):
		return "mass_assignment"
	case strings.Contains(padded, "_csrf_") || strings.Contains(padded, "_cross_site_request_forgery_"):
		return "csrf"
	case strings.Contains(padded, "_xxe_") || strings.Contains(padded, "_xml_external_entity_"):
		return "xxe"
	case strings.Contains(padded, "_path_traversal_") || strings.Contains(padded, "_directory_traversal_"):
		return "path_traversal"
	case strings.Contains(padded, "_ssti_") || strings.Contains(padded, "_server_side_template_injection_") ||
		strings.Contains(padded, "_template_injection_"):
		return "ssti"
	case strings.Contains(padded, "_rce_") || strings.Contains(padded, "_remote_code_execution_") ||
		strings.Contains(padded, "_command_injection_") || strings.Contains(padded, "_os_command_injection_") ||
		strings.Contains(padded, "_cmdi_") || strings.Contains(padded, "_code_injection_") ||
		strings.Contains(padded, "_remote_command_execution_"):
		return "rce"
	case strings.Contains(padded, "_auth_bypass_") || strings.Contains(padded, "_authentication_bypass_") ||
		strings.Contains(padded, "_improper_authentication_") || strings.Contains(padded, "_broken_authentication_"):
		return "auth_bypass"
	case strings.Contains(padded, "_sensitive_data_exposure_") || strings.Contains(padded, "_information_disclosure_") ||
		strings.Contains(padded, "_info_disclosure_") || strings.Contains(padded, "_data_exposure_") ||
		strings.Contains(padded, "_exposure_of_sensitive_information_"):
		return "sensitive_data_exposure"
	case strings.Contains(padded, "_file_upload_") || strings.Contains(padded, "_unrestricted_file_upload_") ||
		strings.Contains(padded, "_arbitrary_file_upload_") || strings.Contains(padded, "_malicious_file_upload_"):
		return "file_upload"
	case strings.Contains(padded, "_open_redirect_") || strings.Contains(padded, "_url_redirection_") ||
		strings.Contains(padded, "_unvalidated_redirect_"):
		return "open_redirect"
	case strings.Contains(padded, "_race_condition_") || strings.Contains(padded, "_toctou_"):
		return "race_condition"
	case strings.Contains(padded, "_deserialization_") || strings.Contains(padded, "_insecure_deserialization_") ||
		strings.Contains(padded, "_deserialization_of_untrusted_data_"):
		return "deserialization"
	case strings.Contains(padded, "_prototype_pollution_"):
		return "prototype_pollution"
	}
	return tok
}

func canonicalFindingAssetKey(assetIDs []int64, preferredHost, corpus string) string {
	if len(assetIDs) > 0 {
		seen := make(map[int64]struct{}, len(assetIDs))
		ids := make([]int64, 0, len(assetIDs))
		for _, id := range assetIDs {
			if id > 0 {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
		if len(ids) > 0 {
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = strconv.FormatInt(id, 10)
			}
			return "ids:" + strings.Join(parts, ",")
		}
	}
	if preferredHost != "" {
		return "host:" + preferredHost
	}
	for _, raw := range fpURLRe.FindAllString(corpus, 8) {
		raw = strings.TrimRight(raw, ".,;:!?)`'\x22")
		u, err := url.Parse(raw)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			continue
		}
		return "host:" + strings.ToLower(strings.TrimSuffix(u.Host, "."))
	}
	return ""
}

type fpEndpointCandidate struct {
	fieldIdx   int // 0=name, 1=summary, 2=evidence
	order      int
	method     string
	host       string
	path       string
	params     []string
	isPreamble bool
	score      int
}

type fpSpan struct{ start, end int }

func spansOverlap(spans []fpSpan, s, e int) bool {
	for _, sp := range spans {
		if s < sp.end && e > sp.start {
			return true
		}
	}
	return false
}

var fpParamStopwords = map[string]bool{
	"is": true, "was": true, "are": true, "be": true, "in": true, "on": true,
	"of": true, "to": true, "for": true, "with": true, "from": true, "by": true,
	"as": true, "at": true, "the": true, "a": true, "an": true, "that": true,
	"this": true, "name": true, "value": true, "values": true, "type": true,
	"and": true, "or": true, "not": true, "can": true, "may": true,
}

var fpNameGenericTokens = map[string]bool{
	"with": true, "from": true, "that": true, "this": true, "into": true, "over": true,
	"vuln": true, "vulnerability": true, "finding": true, "issue": true, "error": true,
	"bypass": true, "injection": true, "sqli": true, "idor": true, "bola": true,
	"ssrf": true, "mass": true, "assignment": true, "cross": true, "site": true,
	"scripting": true, "broken": true, "object": true, "level": true, "authorization": true,
	"access": true, "control": true, "authenticated": true, "unauthenticated": true,
	"admin": true, "user": true, "users": true, "login": true, "auth": true,
	"api": true, "rest": true, "http": true, "https": true, "endpoint": true,
	"server": true, "client": true, "request": true, "response": true,
	"confirmed": true, "verified": true, "reverified": true, "boolean": true,
	"union": true, "blind": true, "reflected": true, "stored": true,
}

func extractNameAnchors(name string) (paths map[string]bool, tokens map[string]bool) {
	paths = make(map[string]bool)
	tokens = make(map[string]bool)
	for _, raw := range fpURLRe.FindAllString(name, -1) {
		raw = strings.TrimRight(raw, ".,;:!?)`'\x22")
		if u, err := url.Parse(raw); err == nil {
			if p := normalizeEndpointPath(u.Path); p != "" {
				paths[p] = true
			}
		}
	}
	for _, m := range fpBarePathRe.FindAllStringSubmatch(name, -1) {
		if len(m) == 2 {
			if p, _ := splitPathAndQuery(m[1]); p != "" {
				paths[p] = true
			}
		}
	}
	for _, part := range fpNonAlnumRe.Split(strings.ToLower(name), -1) {
		if len(part) >= 4 && !fpNameGenericTokens[part] {
			tokens[part] = true
		}
	}
	return paths, tokens
}

func isIncidentalAuthOrStaticPath(p string) bool {
	switch p {
	case "/login", "/signin", "/sign-in", "/auth", "/auth/login",
		"/api/login", "/api/auth/login", "/rest/user/login",
		"/oauth/token", "/logout", "/session", "/csrf", "/health", "/status":
		return true
	}
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func isCommonOSPath(p string) bool {
	for _, prefix := range []string{"/etc/", "/bin/", "/usr/", "/var/", "/tmp/", "/proc/", "/dev/", "/root/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func extractClauseCandidates(fieldIdx int, clause string, nextOrder *int) ([]fpEndpointCandidate, bool) {
	type rawMatch struct {
		start, end int
		method     string
		host       string
		path       string
		params     []string
	}
	var rawMatches []rawMatch
	var occupied []fpSpan

	for _, loc := range fpMethodURLRe.FindAllStringSubmatchIndex(clause, -1) {
		if len(loc) < 6 {
			continue
		}
		rawURL := strings.TrimRight(clause[loc[4]:loc[5]], ".,;:!?)`'\x22")
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		p := normalizeEndpointPath(u.Path)
		occupied = append(occupied, fpSpan{loc[0], loc[1]})
		if p == "" {
			continue
		}
		rawMatches = append(rawMatches, rawMatch{
			start:  loc[0],
			end:    loc[1],
			method: strings.ToUpper(clause[loc[2]:loc[3]]),
			host:   strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Host), ".")),
			path:   p,
			params: sortedQueryParamNames(u.RawQuery),
		})
	}

	for _, loc := range fpURLRe.FindAllStringIndex(clause, -1) {
		if spansOverlap(occupied, loc[0], loc[1]) {
			continue
		}
		rawURL := strings.TrimRight(clause[loc[0]:loc[1]], ".,;:!?)`'\x22")
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		p := normalizeEndpointPath(u.Path)
		occupied = append(occupied, fpSpan{loc[0], loc[1]})
		if p == "" {
			continue
		}
		rawMatches = append(rawMatches, rawMatch{
			start:  loc[0],
			end:    loc[1],
			host:   strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Host), ".")),
			path:   p,
			params: sortedQueryParamNames(u.RawQuery),
		})
	}

	for _, loc := range fpMethodPathRe.FindAllStringSubmatchIndex(clause, -1) {
		if len(loc) < 6 || spansOverlap(occupied, loc[0], loc[1]) {
			continue
		}
		candidate := strings.TrimRight(clause[loc[4]:loc[5]], ".,;:!?)`'\x22")
		if len(candidate) <= 1 || strings.HasPrefix(candidate, "//") {
			continue
		}
		p, params := splitPathAndQuery(candidate)
		if p == "" {
			continue
		}
		occupied = append(occupied, fpSpan{loc[0], loc[1]})
		rawMatches = append(rawMatches, rawMatch{
			start:  loc[0],
			end:    loc[1],
			method: strings.ToUpper(clause[loc[2]:loc[3]]),
			path:   p,
			params: params,
		})
	}

	for _, loc := range fpBarePathRe.FindAllStringSubmatchIndex(clause, -1) {
		if len(loc) < 4 || spansOverlap(occupied, loc[2], loc[3]) {
			continue
		}
		candidate := strings.TrimRight(clause[loc[2]:loc[3]], ".,;:!?)`'\x22")
		if len(candidate) <= 1 || strings.HasPrefix(candidate, "//") {
			continue
		}
		p, params := splitPathAndQuery(candidate)
		if p == "" || isCommonOSPath(p) {
			continue
		}
		occupied = append(occupied, fpSpan{loc[2], loc[3]})
		rawMatches = append(rawMatches, rawMatch{
			start:  loc[2],
			end:    loc[3],
			path:   p,
			params: params,
		})
	}

	sort.Slice(rawMatches, func(i, j int) bool { return rawMatches[i].start < rawMatches[j].start })

	clauseHasVuln := fpVulnHintRe.MatchString(clause)
	clauseIsPreamble := fpPreambleRe.MatchString(clause) && !clauseHasVuln

	out := make([]fpEndpointCandidate, 0, len(rawMatches))
	for i, rm := range rawMatches {
		prefixStart := 0
		if i > 0 {
			prefixStart = rawMatches[i-1].end
		}
		localPrefix := clause[prefixStart:rm.start]
		localEnd := len(clause)
		if i+1 < len(rawMatches) {
			localEnd = rawMatches[i+1].start
		}
		localWindow := clause[prefixStart:localEnd]

		localVuln := fpVulnHintRe.MatchString(localWindow)
		isPreamble := clauseIsPreamble || (fpPreambleRe.MatchString(localPrefix) && !localVuln)

		*nextOrder++
		out = append(out, fpEndpointCandidate{
			fieldIdx:   fieldIdx,
			order:      *nextOrder,
			method:     rm.method,
			host:       rm.host,
			path:       rm.path,
			params:     rm.params,
			isPreamble: isPreamble,
		})
	}
	return out, clauseIsPreamble
}

func scoreEndpointCandidate(c *fpEndpointCandidate, namePaths, nameTokens map[string]bool, clauseHasVuln bool) {
	switch c.fieldIdx {
	case 0:
		c.score += 40
	case 1:
		c.score += 15
	case 2:
		c.score += 5
	}
	if namePaths[c.path] {
		c.score += 50
	} else {
		for _, seg := range strings.Split(strings.Trim(c.path, "/"), "/") {
			for _, tok := range fpNonAlnumRe.Split(seg, -1) {
				if nameTokens[tok] {
					c.score += 50
					goto afterNameBoost
				}
			}
		}
	}
afterNameBoost:
	if c.isPreamble {
		c.score -= 80
	} else if clauseHasVuln {
		c.score += 30
	}
	if isIncidentalAuthOrStaticPath(c.path) {
		c.score -= 25
	}
}

func canonicalFindingEndpointKey(name, summary, evidence string) (string, string) {
	namePaths, nameTokens := extractNameAnchors(name)
	fields := []string{name, summary, evidence}
	var candidates []fpEndpointCandidate
	var paramNames []string
	order := 0

	for fieldIdx, text := range fields {
		for _, clause := range fpClauseSplitRe.Split(text, -1) {
			clause = strings.TrimSpace(clause)
			if clause == "" {
				continue
			}
			clauseHasVuln := fpVulnHintRe.MatchString(clause)
			cands, clauseIsPreamble := extractClauseCandidates(fieldIdx, clause, &order)
			for i := range cands {
				scoreEndpointCandidate(&cands[i], namePaths, nameTokens, clauseHasVuln)
			}
			candidates = append(candidates, cands...)

			if !clauseIsPreamble {
				for _, m := range fpParamRe.FindAllStringSubmatch(clause, 4) {
					if len(m) == 2 {
						pName := strings.ToLower(strings.TrimSpace(m[1]))
						if pName != "" && !fpParamStopwords[pName] {
							paramNames = append(paramNames, pName)
						}
					}
				}
			}
		}
	}

	var pathSig, methodSig, selectedHost string
	if len(candidates) > 0 {
		best := candidates[0]
		for _, c := range candidates[1:] {
			if c.score > best.score || (c.score == best.score && c.order < best.order) {
				best = c
			}
		}
		pathSig = best.path
		selectedHost = best.host

		// Merge HTTP method and query parameter names from candidates for the chosen path,
		// preferring non-preamble and higher-scoring mentions.
		bestMethodScore := -1 << 30
		for _, c := range candidates {
			if c.path != pathSig {
				continue
			}
			if !c.isPreamble {
				paramNames = append(paramNames, c.params...)
			}
			if c.method != "" && (methodSig == "" || c.score > bestMethodScore) {
				methodSig = c.method
				bestMethodScore = c.score
			}
			if selectedHost == "" && c.host != "" {
				selectedHost = c.host
			}
		}
		if len(paramNames) == 0 {
			paramNames = append(paramNames, best.params...)
		}
	}

	paramNames = dedupSortedStrings(paramNames)
	if pathSig == "" && len(paramNames) == 0 {
		return "", ""
	}
	var parts []string
	if methodSig != "" {
		parts = append(parts, "method:"+methodSig)
	}
	parts = append(parts, "path:"+pathSig)
	if len(paramNames) > 0 {
		parts = append(parts, "params:"+strings.Join(paramNames, ","))
	}
	return strings.Join(parts, "|"), selectedHost
}

func canonicalAuthContext(name, summary, evidence string) string {
	joined := strings.Join([]string{name, summary, evidence}, "\n")
	// Strip URLs, paths, and key=value query/payload pairs so tokens like
	// /rest/admin/... or ?user=admin do not inject false privilege context.
	cleaned := fpURLRe.ReplaceAllString(joined, " ")
	cleaned = fpBarePathRe.ReplaceAllString(cleaned, " ")
	cleaned = fpKeyValueRe.ReplaceAllString(cleaned, " ")
	cleaned = fpAdminGoalRe.ReplaceAllString(cleaned, " ")

	if fpAuthUnauthRe.MatchString(cleaned) {
		return "unauthenticated"
	}
	// Check non-admin / regular user before admin so "non-admin user" cannot match admin.
	if fpAuthUserRe.MatchString(cleaned) {
		return "user"
	}
	if fpAuthAdminRe.MatchString(cleaned) {
		return "admin"
	}
	return ""
}

func splitPathAndQuery(raw string) (string, []string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)`'\x22")
	pathPart, queryPart, _ := strings.Cut(raw, "?")
	return normalizeEndpointPath(pathPart), sortedQueryParamNames(queryPart)
}

func normalizeEndpointSegment(seg string) string {
	if seg == "" {
		return ""
	}
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
		return "{id}"
	}
	if strings.HasPrefix(seg, ":") && len(seg) > 1 {
		return "{id}"
	}
	allDigits := true
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "{id}"
	}
	if fpUUIDSegRe.MatchString(seg) || fpHexIDSegRe.MatchString(seg) {
		return "{id}"
	}
	return seg
}

func normalizeEndpointPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	p = strings.ToLower(p)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		segs[i] = normalizeEndpointSegment(seg)
	}
	return strings.Join(segs, "/")
}

func sortedQueryParamNames(rawQuery string) []string {
	if strings.TrimSpace(rawQuery) == "" {
		return nil
	}
	var names []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, _, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(k); err == nil {
			k = decoded
		}
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			names = append(names, k)
		}
	}
	return dedupSortedStrings(names)
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
func isDismissedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "false_positive", "ignored", "duplicate":
		return true
	default:
		return false
	}
}

// fingerprintDuplicate checks already registered active findings in this task,
// its directly related tasks, and tasks sharing the same assets for an exact
// deterministic fingerprint match (#473).
func (t *ToolSet) fingerprintDuplicate(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	if t.ts == nil {
		return findingFingerprintMatch{}, false
	}
	candFP := FindingFingerprint(in)
	if candFP == "" {
		return findingFingerprintMatch{}, false
	}
	nodes, err := t.ts.ListByKindWithSources(db.KindFinding, 500)
	if err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: failed to list findings", "err", err)
		return findingFingerprintMatch{}, false
	}
	if len(in.AssetIDs) > 0 {
		if cross, err := t.ts.FindingsSharingAssets(in.AssetIDs, t.taskID, 100); err == nil {
			seen := make(map[int64]bool, len(nodes))
			for _, n := range nodes {
				if n != nil {
					seen[n.ID] = true
				}
			}
			for _, n := range cross {
				if n != nil && !seen[n.ID] {
					nodes = append(nodes, n)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return findingFingerprintMatch{}, false
	}
	if err := t.ts.PopulateFindingTrafficIDs(nodes); err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: populate finding ids failed", "err", err)
		return findingFingerprintMatch{}, false
	}
	findingIDs := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if n != nil && n.FindingID > 0 {
			findingIDs = append(findingIDs, n.FindingID)
		}
	}
	if len(findingIDs) == 0 {
		return findingFingerprintMatch{}, false
	}
	meta, err := t.ts.FindingDedupMetadata(findingIDs)
	if err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: load finding metadata failed", "err", err)
		return findingFingerprintMatch{}, false
	}
	// Check newest first for deterministic match selection.
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		if n == nil || n.FindingID <= 0 {
			continue
		}
		m := meta[n.FindingID]
		if isDismissedFindingStatus(m.Status) {
			continue
		}
		var payload struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Status    string `json:"status"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if isDismissedFindingStatus(payload.Status) {
			continue
		}
		existingFP := FindingFingerprint(db.RecordFindingInput{
			VulnClass: payload.VulnClass,
			Name:      payload.Name,
			Summary:   payload.Summary,
			Evidence:  payload.Evidence.PoC,
			AssetIDs:  m.AssetIDs,
		})
		if existingFP != "" && existingFP == candFP {
			slog.Info("[dedup] deterministic fingerprint matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "fingerprint", candFP)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candFP,
			}, true
		}
	}
	return findingFingerprintMatch{}, false
}
