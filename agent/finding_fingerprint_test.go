package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingFingerprintDeterminismAndDistinctness(t *testing.T) {
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on search",
		Summary:   "GET https://app.example.test/api/v1/products/search?q=1&sort=asc is injectable",
		AssetIDs:  []int64{42, 10},
	}
	sameReordered := db.RecordFindingInput{
		VulnClass: "sqli",
		Name:      "Re-verified SQLi",
		Summary:   "Confirmed again on GET https://APP.EXAMPLE.TEST/api/v1/products/search/?sort=desc&q=2",
		AssetIDs:  []int64{10, 42, 10},
	}
	fp1 := FindingFingerprint(base)
	fp2 := FindingFingerprint(sameReordered)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("equivalent findings must yield identical non-empty fingerprint: fp1=%q fp2=%q", fp1, fp2)
	}

	// Distinct endpoint on same host/asset must produce a different fingerprint.
	diffEndpoint := base
	diffEndpoint.Summary = "GET https://app.example.test/api/v1/users/search?q=1 is injectable"
	if fp3 := FindingFingerprint(diffEndpoint); fp3 == "" || fp3 == fp1 {
		t.Fatalf("different endpoint must yield different fingerprint: fp1=%q fp3=%q", fp1, fp3)
	}

	// Distinct parameter on same path must produce a different fingerprint.
	diffParam := base
	diffParam.Summary = "GET https://app.example.test/api/v1/products/search?category=1 is injectable"
	if fp4 := FindingFingerprint(diffParam); fp4 == "" || fp4 == fp1 {
		t.Fatalf("different parameter must yield different fingerprint: fp1=%q fp4=%q", fp1, fp4)
	}

	// Distinct vulnerability class on same endpoint must produce a different fingerprint.
	diffClass := base
	diffClass.VulnClass = "XSS"
	if fp5 := FindingFingerprint(diffClass); fp5 == "" || fp5 == fp1 {
		t.Fatalf("different vulnclass must yield different fingerprint: fp1=%q fp5=%q", fp1, fp5)
	}

	// Missing endpoint or missing asset/host returns "" (no false collision).
	noEndpoint := db.RecordFindingInput{VulnClass: "SQLi", Summary: "generic database error", AssetIDs: []int64{10}}
	if fp := FindingFingerprint(noEndpoint); fp != "" {
		t.Fatalf("missing endpoint must return empty fingerprint, got %q", fp)
	}
	noAssetOrHost := db.RecordFindingInput{VulnClass: "SQLi", Summary: "GET /login?user=a is injectable"}
	if fp := FindingFingerprint(noAssetOrHost); fp != "" {
		t.Fatalf("missing asset/host must return empty fingerprint, got %q", fp)
	}
}

type countingTriageClient struct {
	calls atomic.Int64
	ans   DuplicateAnswer
}

func (c *countingTriageClient) Duplicate(_ context.Context, _ TriageCandidate, _ []TriageCandidate) (DuplicateAnswer, error) {
	c.calls.Add(1)
	return c.ans, nil
}

func TestReportFindingFingerprintDedupWithoutTriageClientAndComplementsTriage(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("fingerprint dedup", "verify deterministic dedup", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	// 1. First registration with URL host + vulnclass + endpoint succeeds.
	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}
	nodes := findingNodes(t, ts)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 finding after first report, got %d", len(nodes))
	}
	origFID, origNID := nodes[0].FindingID, nodes[0].ID

	// 2. Re-verification with reworded summary on the same host+endpoint+param+class
	// is suppressed deterministically even with NO triage client configured.
	triageMock := &countingTriageClient{}
	ts.SetTriageClient(triageMock)
	dup := `{"vulnclass":"sqli","severity":"high","name":"Re-verified login SQLi","summary":"Re-confirmed SQL injection on POST https://TARGET.LAB.LOCAL/api/login/?user=test"}`
	res := callGuardTool(t, ts.addFinding(), dup)
	if res.IsError {
		t.Fatalf("duplicate suppression returned error: %s", res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "duplicate_not_registered") || !strings.Contains(text, `"dedup_source":"fingerprint"`) {
		t.Fatalf("expected deterministic fingerprint suppression, got: %s", text)
	}
	if triageMock.calls.Load() != 0 {
		t.Fatalf("fingerprint hit must short-circuit before LLM triage, got %d triage calls", triageMock.calls.Load())
	}
	var ans struct {
		DuplicateOfFindingID int64  `json:"duplicate_of_finding_id"`
		DuplicateOfNodeID    int64  `json:"duplicate_of_finding_node_id"`
		Fingerprint          string `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(text[strings.Index(text, "{"):]), &ans); err != nil {
		t.Fatalf("parse suppression json: %v (%s)", err, text)
	}
	if ans.DuplicateOfFindingID != origFID || ans.DuplicateOfNodeID != origNID || !strings.HasPrefix(ans.Fingerprint, "fp:") {
		t.Fatalf("unexpected suppression payload: %+v (want finding=%d node=%d)", ans, origFID, origNID)
	}
	if !strings.Contains(text, "finding_id="+strconv.FormatInt(origNID, 10)) {
		t.Fatalf("suppression note must reference node id %d: %s", origNID, text)
	}
	if got := len(findingNodes(t, ts)); got != 1 {
		t.Fatalf("expected still 1 finding after suppression, got %d", got)
	}

	// 3. A distinct endpoint on the same host is NOT suppressed by fingerprint and
	// falls through to LLM triage (which returns distinct -> registers).
	distinct := `{"vulnclass":"sqli","severity":"high","name":"Search SQLi","summary":"GET https://target.lab.local/api/search?q=abc vulnerable to UNION SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), distinct); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("distinct endpoint should register, got: %s", res.Flatten())
	}
	if triageMock.calls.Load() != 1 {
		t.Fatalf("non-matching fingerprint must fall through to LLM triage, got %d calls", triageMock.calls.Load())
	}
	if got := len(findingNodes(t, ts)); got != 2 {
		t.Fatalf("expected 2 findings after distinct endpoint, got %d", got)
	}

	// 4. force_register=true overrides deterministic fingerprint suppression.
	forced := `{"force_register":true,"vulnclass":"sqli","severity":"high","name":"Distinct root cause on login","summary":"POST https://target.lab.local/api/login?user=admin second bug"}`
	if res := callGuardTool(t, ts.addFinding(), forced); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("force_register must override fingerprint suppression, got: %s", res.Flatten())
	}
	if got := len(findingNodes(t, ts)); got != 3 {
		t.Fatalf("expected 3 findings after force_register, got %d", got)
	}

	// 5. Dismissed (false_positive) findings must not suppress a new registration.
	if _, err := d.Exec(`UPDATE findings SET status='false_positive' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	ts.SetTriageClient(nil)
	if res := callGuardTool(t, ts.addFinding(), dup); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("false_positive finding must not suppress re-discovery, got: %s", res.Flatten())
	}
	if got := len(findingNodes(t, ts)); got != 4 {
		t.Fatalf("expected 4 findings after false_positive re-discovery, got %d", got)
	}
}

func TestFindingFingerprintFirstURLCollisionAndEndpointAnchoring(t *testing.T) {
	// Auth/login preamble before the actual vulnerable endpoint must NOT collapse
	// unrelated endpoints onto /rest/user/login or /login.
	direct := db.RecordFindingInput{
		VulnClass: "IDOR",
		Name:      "Basket IDOR",
		Summary:   "GET https://juice.local/rest/basket/2 returns another customer's basket",
		AssetIDs:  []int64{7},
	}
	withAuthPreamble := db.RecordFindingInput{
		VulnClass: "BOLA",
		Name:      "Customer Basket Access",
		Summary:   "After authenticating via POST https://juice.local/rest/user/login, GET https://juice.local/rest/basket/2 exposes another user's basket",
		Evidence:  "1. POST https://juice.local/rest/user/login -> 200 OK\n2. GET https://juice.local/rest/basket/2 -> 200 OK",
		AssetIDs:  []int64{7},
	}
	withRootAndLogin := db.RecordFindingInput{
		VulnClass: "CWE-639",
		Name:      "IDOR on /rest/basket/2",
		Summary:   "Starting from https://juice.local/, logged in at https://juice.local/login, then exploited GET /rest/basket/2",
		AssetIDs:  []int64{7},
	}

	fpDirect := FindingFingerprint(direct)
	fpAuthPreamble := FindingFingerprint(withAuthPreamble)
	fpRootLogin := FindingFingerprint(withRootAndLogin)
	if fpDirect == "" || fpDirect != fpAuthPreamble || fpDirect != fpRootLogin {
		t.Fatalf("expected auth-preamble findings to match direct endpoint fingerprint:\ndirect=%q\nauth=%q\nroot=%q",
			fpDirect, fpAuthPreamble, fpRootLogin)
	}

	// A second distinct endpoint sharing the exact same /rest/user/login preamble MUST remain distinct.
	otherWithSamePreamble := db.RecordFindingInput{
		VulnClass: "IDOR",
		Name:      "Complaints access",
		Summary:   "After authenticating via POST https://juice.local/rest/user/login, GET https://juice.local/api/Complaints/2 exposes another user's complaint",
		AssetIDs:  []int64{7},
	}
	if fpOther := FindingFingerprint(otherWithSamePreamble); fpOther == "" || fpOther == fpDirect {
		t.Fatalf("distinct endpoint with same login preamble must stay distinct: direct=%q other=%q", fpDirect, fpOther)
	}

	// A genuine vulnerability on the login endpoint itself MUST still resolve to /rest/user/login.
	loginSQLi := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "Login Admin SQLi",
		Summary:   "POST https://juice.local/rest/user/login is vulnerable to SQL injection",
		AssetIDs:  []int64{7},
	}
	fpLogin := FindingFingerprint(loginSQLi)
	if fpLogin == "" || fpLogin == fpDirect {
		t.Fatalf("genuine login endpoint finding must yield valid distinct fingerprint: fpLogin=%q fpDirect=%q", fpLogin, fpDirect)
	}

	// Name-anchored path overrides earlier incidental path in Summary even without explicit preamble wording.
	nameAnchored := db.RecordFindingInput{
		VulnClass: "XSS",
		Name:      "Reflected XSS on /api/Feedbacks",
		Summary:   "Visited https://juice.local/login and navigated to https://juice.local/api/Feedbacks?comment=1",
		AssetIDs:  []int64{7},
	}
	directXSS := db.RecordFindingInput{
		VulnClass: "CWE-79",
		Name:      "Feedback XSS",
		Summary:   "https://juice.local/api/Feedbacks?comment=%3Cscript%3Ealert(1)%3C/script%3E",
		AssetIDs:  []int64{7},
	}
	if fpA, fpB := FindingFingerprint(nameAnchored), FindingFingerprint(directXSS); fpA == "" || fpA != fpB {
		t.Fatalf("name-anchored path must override earlier incidental login path: fpA=%q fpB=%q", fpA, fpB)
	}
}

func TestFindingFingerprintVulnClassSynonymsAndCWEAliases(t *testing.T) {
	synonymGroups := [][]string{
		{"SQLi", "SQL Injection", "CWE-89", "Blind SQL Injection (CWE-89)", "UNION SQLi"},
		{"IDOR", "BOLA", "Broken Object Level Authorization", "Insecure Direct Object Reference", "CWE-639"},
		{"XSS", "Cross-Site Scripting", "Reflected XSS", "Stored Cross-Site Scripting (CWE-79)", "CWE-79"},
		{"SSRF", "Server-Side Request Forgery", "CWE-918"},
		{"JWT", "JSON Web Token", "JWT Signature Bypass", "CWE-345", "CWE-347"},
		{"Mass Assignment", "BOPLA", "Broken Object Property Level Authorization", "CWE-915"},
		{"SSTI", "Server-Side Template Injection", "Template Injection", "CWE-1336"},
		{"RCE", "Remote Code Execution", "Command Injection", "OS Command Injection", "CWE-78", "CWE-94"},
		{"NoSQLi", "NoSQL Injection", "NoSQL", "CWE-943"},
		{"auth_bypass", "Authentication Bypass", "Improper Authentication", "CWE-287"},
		{"sensitive_data_exposure", "Information Disclosure", "Data Exposure", "CWE-200"},
		{"file_upload", "Unrestricted File Upload", "Arbitrary File Upload", "CWE-434"},
		{"open_redirect", "URL Redirection", "Unvalidated Redirect", "CWE-601"},
		{"race_condition", "TOCTOU", "CWE-362"},
		{"deserialization", "Insecure Deserialization", "Deserialization of Untrusted Data", "CWE-502"},
		{"prototype_pollution", "Prototype Pollution", "CWE-1321"},
	}

	groupFPs := make([]string, 0, len(synonymGroups))
	for _, group := range synonymGroups {
		var first string
		for _, vc := range group {
			fp := FindingFingerprint(db.RecordFindingInput{
				VulnClass: vc,
				Name:      "Test",
				Summary:   "GET https://juice.local/api/Products/1?q=x",
				AssetIDs:  []int64{1},
			})
			if fp == "" {
				t.Fatalf("expected non-empty fingerprint for vulnclass %q", vc)
			}
			if first == "" {
				first = fp
			} else if fp != first {
				t.Fatalf("vulnclass %q (%q) did not collapse with %q (%q)", vc, fp, group[0], first)
			}
		}
		groupFPs = append(groupFPs, first)
	}

	// Ensure distinct vulnerability families produce distinct fingerprints.
	for i := 0; i < len(groupFPs); i++ {
		for j := i + 1; j < len(groupFPs); j++ {
			if groupFPs[i] == groupFPs[j] {
				t.Fatalf("distinct vulnclass groups %d and %d collided: %q", i, j, groupFPs[i])
			}
		}
	}

	// NoSQL injection must NOT collapse into SQLi.
	fpSQLi := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "SQLi",
		Summary:   "GET https://juice.local/rest/products/search?q=1",
	})
	fpNoSQL := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "NoSQL Injection",
		Summary:   "GET https://juice.local/rest/products/search?q=1",
	})
	if fpSQLi == "" || fpNoSQL == "" || fpSQLi == fpNoSQL {
		t.Fatalf("NoSQL injection must remain distinct from SQLi: sqli=%q nosql=%q", fpSQLi, fpNoSQL)
	}
}

func TestFindingFingerprintMethodParamsAndPrivilegeContext(t *testing.T) {
	// Different HTTP methods on the same endpoint must remain distinct.
	fpGet := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR",
		Summary:   "GET https://juice.local/api/BasketItems/1",
	})
	fpDelete := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR",
		Summary:   "DELETE https://juice.local/api/BasketItems/1",
	})
	fpNoMethod := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR",
		Summary:   "https://juice.local/api/BasketItems/1",
	})
	if fpGet == "" || fpDelete == "" || fpNoMethod == "" {
		t.Fatalf("expected non-empty fingerprints: get=%q del=%q none=%q", fpGet, fpDelete, fpNoMethod)
	}
	if fpGet == fpDelete || fpGet == fpNoMethod || fpDelete == fpNoMethod {
		t.Fatalf("different/omitted HTTP methods must be distinct: get=%q del=%q none=%q", fpGet, fpDelete, fpNoMethod)
	}

	// Distinct privilege contexts (unauthenticated vs user vs admin) on the same endpoint must remain distinct.
	fpUnauth := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR",
		Summary:   "Unauthenticated GET https://juice.local/api/BasketItems/1 exposes basket items",
	})
	fpUser := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR",
		Summary:   "GET https://juice.local/api/BasketItems/1 exposes basket items as a regular user",
	})
	fpAdmin := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "IDOR",
		Summary:   "GET https://juice.local/api/BasketItems/1 exposes basket items when authenticated as admin",
	})
	if fpUnauth == fpUser || fpUnauth == fpAdmin || fpUser == fpAdmin {
		t.Fatalf("privilege contexts must remain distinct: unauth=%q user=%q admin=%q", fpUnauth, fpUser, fpAdmin)
	}

	// Synonyms within each privilege context must collapse.
	fpUnauthAlt := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "BOLA",
		Summary:   "GET https://juice.local/api/BasketItems/1 accessible without authentication",
	})
	if fpUnauthAlt != fpUnauth {
		t.Fatalf("unauthenticated synonyms must collapse: %q vs %q", fpUnauth, fpUnauthAlt)
	}

	fpUserAlt := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "CWE-639",
		Summary:   "Non-admin user can access GET https://juice.local/api/BasketItems/1",
	})
	if fpUserAlt != fpUser {
		t.Fatalf("user privilege synonyms must collapse: %q vs %q", fpUser, fpUserAlt)
	}

	fpAdminAlt := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "Broken Object Level Authorization",
		Summary:   "Logged in as administrator on GET https://juice.local/api/BasketItems/1",
	})
	if fpAdminAlt != fpAdmin {
		t.Fatalf("admin privilege synonyms must collapse: %q vs %q", fpAdmin, fpAdminAlt)
	}

	// Path segments like /rest/admin/... and escalation targets like "gain admin privileges"
	// must NOT falsely override a regular user's privilege context.
	fpAdminPathAsUser := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "Mass Assignment",
		Summary:   "POST https://juice.local/api/Users lets a regular user gain admin privileges via role=admin",
	})
	fpAdminPathAsNonAdmin := FindingFingerprint(db.RecordFindingInput{
		VulnClass: "CWE-915",
		Summary:   "Non-admin user can POST https://juice.local/api/Users to become admin",
	})
	if fpAdminPathAsUser == "" || fpAdminPathAsUser != fpAdminPathAsNonAdmin {
		t.Fatalf("escalation-to-admin wording must classify caller as user, not admin: %q vs %q",
			fpAdminPathAsUser, fpAdminPathAsNonAdmin)
	}
}

func TestFindingFingerprintJuiceShopDuplicates(t *testing.T) {
	// 1. Juice Shop /rest/products/search SQLi with different payloads, wording, and CWE alias.
	sqliA := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "Product Search SQL Injection",
		Summary:   "GET https://juice-shop.local/rest/products/search?q=apple%27%20OR%201=1-- dumps all products and Users table",
		Evidence:  "HTTP 200 OK with admin password hash",
		AssetIDs:  []int64{101},
	}
	sqliB := db.RecordFindingInput{
		VulnClass: "CWE-89",
		Name:      "SQL Injection in catalog search",
		Summary:   "After logging in at https://juice-shop.local/rest/user/login, GET https://JUICE-SHOP.LOCAL/rest/products/search/?q=test%27))%20UNION%20SELECT%201-- returns SQLite error and user rows",
		AssetIDs:  []int64{101},
	}
	if fpA, fpB := FindingFingerprint(sqliA), FindingFingerprint(sqliB); fpA == "" || fpA != fpB {
		t.Fatalf("Juice Shop product search SQLi duplicates must collapse: fpA=%q fpB=%q", fpA, fpB)
	}

	// 2. Juice Shop Basket BOLA/IDOR duplicates with different wording & query values.
	bolaA := db.RecordFindingInput{
		VulnClass: "IDOR",
		Name:      "Basket IDOR",
		Summary:   "As a regular user, GET https://juice-shop.local/rest/basket/1?cache=111 returns victim basket",
		AssetIDs:  []int64{101},
	}
	bolaB := db.RecordFindingInput{
		VulnClass: "Broken Object Level Authorization",
		Name:      "BOLA on basket endpoint",
		Summary:   "First log in via POST https://juice-shop.local/rest/user/login. Then non-admin user sends GET https://juice-shop.local/rest/basket/1/?cache=999",
		AssetIDs:  []int64{101},
	}
	if fpA, fpB := FindingFingerprint(bolaA), FindingFingerprint(bolaB); fpA == "" || fpA != fpB {
		t.Fatalf("Juice Shop basket IDOR duplicates must collapse: fpA=%q fpB=%q", fpA, fpB)
	}

	// 3. Distinct Juice Shop endpoints remain distinct even with identical class & preamble.
	otherEndpoint := db.RecordFindingInput{
		VulnClass: "IDOR",
		Name:      "BasketItems IDOR",
		Summary:   "First log in via POST https://juice-shop.local/rest/user/login. Then non-admin user sends DELETE https://juice-shop.local/api/BasketItems/1",
		AssetIDs:  []int64{101},
	}
	if fpOther, fpBola := FindingFingerprint(otherEndpoint), FindingFingerprint(bolaA); fpOther == "" || fpOther == fpBola {
		t.Fatalf("distinct Juice Shop endpoint must not collide: other=%q bola=%q", fpOther, fpBola)
	}

	// 4. IDOR duplicates across slightly different names and concrete/templated IDs on /rest/basket/{id}.
	idorNum2 := db.RecordFindingInput{
		VulnClass: "IDOR",
		Name:      "Customer Basket Access",
		Summary:   "GET https://juice-shop.local/rest/basket/2 exposes victim basket",
		AssetIDs:  []int64{101},
	}
	idorTemplate := db.RecordFindingInput{
		VulnClass: "BOLA",
		Name:      "Unauthorized read on /rest/basket/{id}",
		Summary:   "GET https://juice-shop.local/rest/basket/{id} leaks another user's items",
		AssetIDs:  []int64{101},
	}
	idorColon := db.RecordFindingInput{
		VulnClass: "CWE-639",
		Name:      "Basket endpoint IDOR",
		Summary:   "GET https://juice-shop.local/rest/basket/:basketId returns other customer basket",
		AssetIDs:  []int64{101},
	}
	fpNum2, fpTpl, fpColon := FindingFingerprint(idorNum2), FindingFingerprint(idorTemplate), FindingFingerprint(idorColon)
	if fpNum2 == "" || fpNum2 != fpTpl || fpNum2 != fpColon {
		t.Fatalf("IDOR variants on /rest/basket/{id} must collapse: num2=%q tpl=%q colon=%q", fpNum2, fpTpl, fpColon)
	}
}
