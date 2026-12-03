package server

import (
	"context"
	"encoding/json"
	"log"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// maxLedgerSkillName caps the skill name stored for a MISS — that string comes
// straight from the model and is otherwise unbounded.
const maxLedgerSkillName = 128

// meteredSkill wraps the Skill meta-tool to append one skill_usage row per call
// and resolve minor casing/punctuation slips before Norma rejects the call.
// The metering lives here rather than in Registry.OnInvoke because OnInvoke only
// receives the resolved Skill: it never fires for an unknown skill name (norma
// returns a tool error before the hook) and it cannot see the caller's args. Both
// matter — a miss tells you which procedure the agents wished existed.
type meteredSkill struct {
	actool.CoreTool
	pg       *db.DB
	reg      *skill.Registry
	agentKey string
	ri       agent.RunInfo
}

// meterSkillTool wraps t with usage metering and normalized skill-name fallback.
func meterSkillTool(t actool.CoreTool, pg *db.DB, reg *skill.Registry, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if pg == nil && reg == nil {
		return t
	}
	return &meteredSkill{CoreTool: t, pg: pg, reg: reg, agentKey: agentKey, ri: ri}
}

func resolveRegistrySkill(reg *skill.Registry, name string) (skill.Skill, bool) {
	if reg == nil {
		return skill.Skill{}, false
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return skill.Skill{}, false
	}
	if s, ok := reg.Get(trimmed); ok {
		return s, true
	}
	list := reg.List()
	if len(list) == 0 {
		return skill.Skill{}, false
	}
	candidates := make([]agent.SkillInfo, 0, len(list))
	for _, s := range list {
		dir := ""
		if s.Dir != "" {
			dir = filepath.Base(s.Dir)
		}
		candidates = append(candidates, agent.SkillInfo{
			Name:        s.Name,
			Description: s.Description,
			WhenToUse:   s.WhenToUse,
			Dir:         dir,
		})
	}
	match, ok := agent.ResolveSkill(trimmed, candidates)
	if !ok {
		return skill.Skill{}, false
	}
	return reg.Get(match.Name)
}

func (m *meteredSkill) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	resolvedInput := m.recordAndResolve(input)
	return m.CoreTool.Call(ctx, resolvedInput, tc)
}

// recordAndResolve resolves minor casing/punctuation slips to the canonical
// skill name (so Norma does not burn a turn) and appends the best-effort usage
// ledger row. A metering failure must never turn into a failed skill invocation.
func (m *meteredSkill) recordAndResolve(input json.RawMessage) json.RawMessage {
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return input // malformed call; norma will reject it too
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return input
	}
	// Resolve to the canonical skill (via exact match, then case-insensitive /
	// hyphen-underscore fallback) and store the directory name so ledger keys
	// match agent_skill_visibility and the skills page.
	found := false
	resolvedInput := input
	if s, ok := resolveRegistrySkill(m.reg, name); ok {
		found = true
		if s.Name != "" && s.Name != in.Name {
			var raw map[string]any
			if err := json.Unmarshal(input, &raw); err == nil && raw != nil {
				raw["name"] = s.Name
				if b, err := json.Marshal(raw); err == nil {
					resolvedInput = b
				}
			}
		}
		if s.Dir != "" {
			name = filepath.Base(s.Dir)
		} else if s.Name != "" {
			name = s.Name
		}
	}
	if m.pg == nil {
		return resolvedInput
	}
	if len(name) > maxLedgerSkillName {
		name = name[:maxLedgerSkillName]
	}
	err := m.pg.InsertSkillUsage(&db.SkillUsage{
		Skill:         name,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
		ArgsLen:       len(in.Args),
		Found:         found,
	})
	if err != nil {
		log.Printf("[skillusage] insert: %v", err)
	}
	return resolvedInput
}
