package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestIngestOffensiveSARIFAndLeadsPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("ingest_offensive_formats", "pg-offensive.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE url LIKE '%pg-offensive.example.com%'`)
	})
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "worker-offensive")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	dir := t.TempDir()
	tool := tools.ingestScanOutput()
	pgSARIF := strings.ReplaceAll(sarifOffensiveFixture, "scan-ingest.example.com", "pg-offensive.example.com")
	pgLeads := strings.ReplaceAll(leadsOffensiveFixture, "scan-ingest.example.com", "pg-offensive.example.com")

	ingest := func(format, content string) map[string]any {
		t.Helper()
		path := filepath.Join(dir, format+".out")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(map[string]string{"format": format, "path": filepath.Base(path)})
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		var out map[string]any
		if err != nil || res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil {
			t.Fatalf("%s: err=%v result=%s", format, err, res.Flatten())
		}
		return out
	}

	if out := ingest("sarif", pgSARIF); out["events"] != 2.0 || out["facts_written"] != 2.0 || out["assets_written"] != 1.0 {
		t.Fatalf("SARIF ingestion: %v", out)
	}
	if out := ingest("leads-tsv", pgLeads); out["events"] != 2.0 || out["facts_written"] != 2.0 || out["assets_written"] != 2.0 {
		t.Fatalf("leads ingestion: %v", out)
	}
	if out := ingest("leads-tsv", pgLeads); out["facts_written"] != 0.0 || out["facts_existing"] != 2.0 {
		t.Fatalf("leads re-ingestion is not idempotent: %v", out)
	}

	allFacts, err := store.ListByKind(db.KindFact, 20)
	if err != nil {
		t.Fatal(err)
	}
	var facts []*db.Node
	for _, fact := range allFacts {
		if fact.Origin == "worker-offensive" {
			facts = append(facts, fact)
		}
	}
	if len(facts) != 4 {
		for _, fact := range facts {
			t.Logf("fact %d: %s", fact.ID, fact.Payload)
		}
		t.Fatalf("ingested facts=%d, want 4", len(facts))
	}
	for _, fact := range facts {
		var payload map[string]any
		if err := json.Unmarshal(fact.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload["source"] != "inference" || payload["confidence"] != "inferred" || payload["provenance"] != factProvenanceRecorded {
			t.Fatalf("unverified result gained wrong provenance: %v", payload)
		}
	}
	var assets int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url LIKE '%pg-offensive.example.com%'`).Scan(&assets); err != nil || assets != 2 {
		t.Fatalf("assets=%d err=%v, want the two distinct normalized URLs", assets, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url LIKE '%pg-offensive.example.com%' AND row_to_json(assets)::text ~ 'scanuser|s3cr3t|evil.example.org'`).Scan(&assets); err != nil || assets != 0 {
		t.Fatalf("credentials or target text leaked into assets: %d err=%v", assets, err)
	}
}
