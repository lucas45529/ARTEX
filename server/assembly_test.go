package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	wireAgentAugment(pg, skillDir, nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment()(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ToggleSkillVisibility(ag.ID, skillName, false) })

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = agent.ToolAugment()(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}

func TestAssembleSkillRegistryDeterministicAcrossQueries(t *testing.T) {
	allReg := skill.NewRegistry()
	allReg.Add(skill.Skill{Name: "zzz-php-lfi", Description: "PHP LFI upload_progress to RCE", Dir: "/skills/zzz-php-lfi"})
	allReg.Add(skill.Skill{Name: "aaa-graphql", Description: "GraphQL introspection and batching", Dir: "/skills/aaa-graphql"})
	allReg.Add(skill.Skill{Name: "api-recon", Description: "API discovery and enumeration", Dir: "/skills/api-recon"})

	nameSet := map[string]bool{
		"zzz-php-lfi": true,
		"aaa-graphql": true,
		"api-recon":   true,
	}

	reg1, idx1, rec1 := assembleSkillRegistryAndHints(allReg, nameSet, "PHP LFI upload_progress")
	reg2, idx2, rec2 := assembleSkillRegistryAndHints(allReg, nameSet, "GraphQL introspection")
	regEmpty, idxEmpty, recEmpty := assembleSkillRegistryAndHints(allReg, nameSet, "")

	if reg1 == nil || reg2 == nil || regEmpty == nil {
		t.Fatal("expected non-nil registries")
	}
	p1 := reg1.Tool().Prompt()
	p2 := reg2.Tool().Prompt()
	p3 := regEmpty.Tool().Prompt()
	if p1 != p2 || p1 != p3 {
		t.Fatalf("Skill tool description differed across sibling queries:\np1=%s\np2=%s", p1, p2)
	}
	if idx1 != idx2 || idx1 != idxEmpty {
		t.Fatalf("SkillIndex differed across sibling queries:\nidx1=%s\nidx2=%s", idx1, idx2)
	}
	if recEmpty != "" {
		t.Fatalf("empty query should produce empty RecommendedSkills, got %q", recEmpty)
	}
	if rec1 == rec2 || rec1 == "" || rec2 == "" {
		t.Fatalf("expected distinct non-empty RecommendedSkills for different queries: rec1=%q rec2=%q", rec1, rec2)
	}
}
