package server

import (
	"encoding/json"
	"slices"
	"testing"
)

// An installation whose operator bound spawn_task and pause_task to agents of
// their own: those agents get the tool that answers and the tool that continues
// such a task, once, and nothing else about the bindings changes.
func TestTaskCounterpartBindingsFollowTheOperatorsAgents(t *testing.T) {
	f := newRelayFixture(t)
	pg := f.m.pg
	const flag = "task_counterpart_bindings_v1"
	keys := []string{"spawn_task", "pause_task", "answer_task_operator", "resume_task"}

	agentsOf := func(key string) []string {
		t.Helper()
		tool, err := pg.GetTool(key)
		if err != nil || tool == nil {
			t.Fatalf("tool %s: %v (%v)", key, tool, err)
		}
		return tool.Agents
	}
	setAgents := func(key string, agents []string) {
		t.Helper()
		raw, _ := json.Marshal(agents)
		if _, err := pg.Exec(`UPDATE tools SET agents=$1::jsonb WHERE key=$2`, string(raw), key); err != nil {
			t.Fatal(err)
		}
	}
	// The test database is shared: put bindings and flag back.
	before := map[string][]string{}
	for _, k := range keys {
		before[k] = agentsOf(k)
	}
	flagBefore, _, _ := pg.GetSetting(flag)
	t.Cleanup(func() {
		for _, k := range keys {
			setAgents(k, before[k])
		}
		_ = pg.SetSetting(flag, flagBefore)
	})
	if flagBefore != "true" {
		t.Fatalf("the server start did not run the one-time binding (flag %q)", flagBefore)
	}

	// The state an installation is in when the new tools arrive: they are seeded
	// onto Auto, the operator's agents hold only the older halves.
	setAgents("spawn_task", []string{"auto", "qa-runner"})
	setAgents("pause_task", []string{"qa-pauser", "auto"})
	setAgents("answer_task_operator", []string{"auto"})
	setAgents("resume_task", []string{"auto"})
	_ = pg.SetSetting(flag, "")

	f.s.seedTaskCounterpartBindings()

	for key, want := range map[string][]string{
		"answer_task_operator": {"auto", "qa-runner"},
		"resume_task":          {"auto", "qa-pauser"},
		"spawn_task":           {"auto", "qa-runner"},
		"pause_task":           {"qa-pauser", "auto"},
	} {
		if got := agentsOf(key); !slices.Equal(got, want) {
			t.Fatalf("%s is bound to %v, want %v", key, got, want)
		}
	}
	if v, _, _ := pg.GetSetting(flag); v != "true" {
		t.Fatalf("the binding is not recorded as done (flag %q)", v)
	}

	// Once: an operator who takes the tool away again keeps it away, and a
	// binding made later is not followed.
	if err := pg.RemoveAgentFromTool("qa-runner", "answer_task_operator"); err != nil {
		t.Fatal(err)
	}
	setAgents("pause_task", []string{"qa-pauser", "auto", "qa-late"})
	f.s.seedTaskCounterpartBindings()
	if got := agentsOf("answer_task_operator"); !slices.Equal(got, []string{"auto"}) {
		t.Fatalf("an unbound agent got answer_task_operator back: %v", got)
	}
	if got := agentsOf("resume_task"); !slices.Equal(got, []string{"auto", "qa-pauser"}) {
		t.Fatalf("resume_task changed on the second run: %v", got)
	}

	// A tool nobody holds hands its counterpart to nobody and stops nothing: the
	// other pair is still served.
	setAgents("spawn_task", []string{})
	setAgents("answer_task_operator", []string{})
	setAgents("pause_task", []string{"qa-pauser"})
	setAgents("resume_task", []string{})
	_ = pg.SetSetting(flag, "")
	f.s.seedTaskCounterpartBindings()
	if got := agentsOf("answer_task_operator"); len(got) != 0 {
		t.Fatalf("answer_task_operator was bound without a holder of spawn_task: %v", got)
	}
	if got := agentsOf("resume_task"); !slices.Equal(got, []string{"qa-pauser"}) {
		t.Fatalf("resume_task is bound to %v, want [qa-pauser]", got)
	}
}
