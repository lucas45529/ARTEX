package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// relayFixture is a server on the test database plus one Auto conversation.
type relayFixture struct {
	s    *Server
	m    *Manager
	ctx  context.Context
	conv *db.Conversation
}

func newRelayFixture(t *testing.T) relayFixture {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	conv, err := m.pg.CreateConversation("auto", "relay test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(conv.ID) })
	return relayFixture{s: s, m: m, ctx: ctx, conv: conv}
}

// newTask creates a task without starting its engine: the test drives the
// intent states itself.
func (f relayFixture) newTask(t *testing.T, convID int64) *Task {
	t.Helper()
	task, err := f.m.CreateTaskWithOptions("relay task", "check the uploaded note", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := f.m.pg.SetTaskOriginConversation(id, convID); err != nil {
		t.Fatal(err)
	}
	return task
}

func pausedIntent(t *testing.T, task *Task, summary, question string) int64 {
	t.Helper()
	id, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": summary}, 0, "paused", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if question != "" {
		n := id
		if _, err := task.Store.AppendActivity(db.Activity{NodeID: &n, Worker: "worker", Kind: "user",
			Summary: db.OperatorQuestionPrefix + question}); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func convTexts(t *testing.T, pg *db.DB, convID int64) []string {
	t.Helper()
	acts, _, err := pg.ConvActivityList(convID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range acts {
		detail, _ := pg.ConvActivityDetail(convID, a.ID)
		out = append(out, a.Worker+"|"+a.Kind+"|"+detail)
	}
	return out
}

// spawn_task remembers the chat it was called from, read from the run's own
// context. A task created outside a conversation has no origin.
func TestSpawnTaskRecordsOriginConversation(t *testing.T) {
	f := newRelayFixture(t)
	spawn := func(ctx context.Context) int64 {
		t.Helper()
		res, err := f.s.toolSpawnTask().Call(ctx, json.RawMessage(`{"description":"origin","goal":"map origin.example.test"}`), nil)
		if err != nil || res.IsError {
			t.Fatalf("spawn_task: err=%v res=%s", err, res.Flatten())
		}
		taskID := strings.TrimSpace(strings.TrimPrefix(res.Flatten(), "task created:"))
		t.Cleanup(func() { _, _ = f.m.DeleteTask(taskID, DeleteTaskOptions{}) })
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil {
			t.Fatalf("task id %q: %v", taskID, err)
		}
		return id
	}
	fromChat := spawn(intercept.WithConvID(f.ctx, f.conv.ID))
	if got, err := f.m.pg.TaskOriginConversation(fromChat); err != nil || got != f.conv.ID {
		t.Fatalf("origin of a task spawned from conversation %d = %d (%v)", f.conv.ID, got, err)
	}
	outside := spawn(f.ctx)
	if got, err := f.m.pg.TaskOriginConversation(outside); err != nil || got != 0 {
		t.Fatalf("origin of a task spawned outside a conversation = %d (%v), want 0", got, err)
	}
	ids, err := f.m.pg.ConversationTaskIDs(f.conv.ID)
	if err != nil || len(ids) != 1 || ids[0] != fromChat {
		t.Fatalf("ConversationTaskIDs=%v (%v), want only %d", ids, err, fromChat)
	}
	// Deleting the conversation clears the link and keeps the task.
	if err := f.m.pg.DeleteConversation(f.conv.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := f.m.pg.TaskOriginConversation(fromChat); err != nil || got != 0 {
		t.Fatalf("origin after the conversation was deleted = %d (%v), want 0", got, err)
	}
	if _, ok := f.m.Task(strconv.FormatInt(fromChat, 10)); !ok {
		t.Fatalf("task %d vanished with its conversation", fromChat)
	}
}

// An operator question is shown once in the chat the task came from, never in
// another chat, and the status tools name the task as waiting for the operator.
func TestOperatorQuestionIsRelayedAndVisible(t *testing.T) {
	f := newRelayFixture(t)
	other, err := f.m.pg.CreateConversation("auto", "other chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteConversation(other.ID) })
	task := f.newTask(t, f.conv.ID)
	orphan := f.newTask(t, 0) // no origin conversation
	const question = "the upload is not readable from this run, please paste its content"
	iid := pausedIntent(t, task, "read the upload", question)
	orphanIID := pausedIntent(t, orphan, "read the upload", question)

	f.s.engine.relayOperatorQuestion(task, iid, question)
	f.s.engine.relayOperatorQuestion(orphan, orphanIID, question)

	got := convTexts(t, f.m.pg, f.conv.ID)
	if len(got) != 1 {
		t.Fatalf("origin conversation has %d entries, want exactly one: %q", len(got), got)
	}
	for _, want := range []string{"auto|text|", "Task #" + task.ID, "intent #" + strconv.FormatInt(iid, 10), question} {
		if !strings.Contains(got[0], want) {
			t.Fatalf("relayed entry lacks %q: %q", want, got[0])
		}
	}
	if texts := convTexts(t, f.m.pg, other.ID); len(texts) != 0 {
		t.Fatalf("an unrelated conversation received the question: %q", texts)
	}

	// The note for the orchestration agent: only for the origin conversation, with
	// the question inside a data frame.
	note := f.s.pendingOperatorNote(f.conv.ID)
	for _, want := range []string{"answer_task_operator", `"task_id":"` + task.ID + `"`, `"intent_id":` + strconv.FormatInt(iid, 10), question} {
		if !strings.Contains(note, want) {
			t.Fatalf("note lacks %q: %q", want, note)
		}
	}
	if strings.Contains(note, `"task_id":"`+orphan.ID+`"`) {
		t.Fatalf("note names a task of no conversation: %q", note)
	}
	if n := f.s.pendingOperatorNote(other.ID); n != "" {
		t.Fatalf("a conversation without waiting tasks got a note: %q", n)
	}

	// get_task_graph: task_state names the wait, paused_intents the question.
	res, err := f.s.toolGetTaskGraph().Call(f.ctx, json.RawMessage(`{"task_id":"`+task.ID+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("get_task_graph: err=%v res=%s", err, res.Flatten())
	}
	var graph struct {
		TaskState struct {
			Status       string         `json:"status"`
			StatusDetail string         `json:"status_detail"`
			Waiting      int            `json:"waiting_for_operator"`
			Hint         string         `json:"state_hint"`
			Intents      map[string]int `json:"intents"`
		} `json:"task_state"`
		Paused []struct {
			ID       int64  `json:"id"`
			Waiting  string `json:"waiting_for"`
			Question string `json:"operator_question"`
		} `json:"paused_intents"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &graph); err != nil {
		t.Fatalf("%v: %s", err, res.Flatten())
	}
	st := graph.TaskState
	if st.StatusDetail != "waiting_for_operator" || st.Waiting != 1 || st.Intents["paused"] != 1 || !strings.Contains(st.Hint, "answer_task_operator") {
		t.Fatalf("task_state=%+v", st)
	}
	if len(graph.Paused) != 1 || graph.Paused[0].ID != iid || graph.Paused[0].Waiting != "operator_reply" || graph.Paused[0].Question != question {
		t.Fatalf("paused_intents=%+v", graph.Paused)
	}

	// list_tasks: the filter finds the waiting tasks and nothing else.
	res, err = f.s.toolListTasks().Call(f.ctx, json.RawMessage(`{"status":"waiting_for_operator"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("list_tasks: err=%v res=%s", err, res.Flatten())
	}
	var list struct {
		Tasks []map[string]any `json:"tasks"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &list); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range list.Tasks {
		seen[row["id"].(string)] = true
		if row["status_detail"] != "waiting_for_operator" {
			t.Fatalf("row without the waiting detail passed the filter: %v", row)
		}
	}
	if !seen[task.ID] || !seen[orphan.ID] || list.Total != len(list.Tasks) {
		t.Fatalf("list_tasks(waiting_for_operator)=%v total=%d", list.Tasks, list.Total)
	}
}

// A failed task says so, with the reason, instead of looking like an empty one.
func TestTaskStateOfFailedTaskCarriesReason(t *testing.T) {
	f := newRelayFixture(t)
	task := f.newTask(t, 0)
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "result", IsError: true,
		Summary: "Goal decomposition failed: 402 insufficient balance"}); err != nil {
		t.Fatal(err)
	}
	if won, err := f.m.SetTaskStatusGuarded(task.ID, "failed", ""); err != nil || !won {
		t.Fatalf("mark failed: won=%v err=%v", won, err)
	}
	st := f.s.taskState(task)
	if st["status"] != "failed" || st["last_error"] != "Goal decomposition failed: 402 insufficient balance" || !strings.Contains(st["state_hint"].(string), "failed and is not running") {
		t.Fatalf("task_state=%v", st)
	}
}

// list_tasks is bounded: the goal is cut, the page is limited, total counts all.
func TestListTasksIsBounded(t *testing.T) {
	f := newRelayFixture(t)
	long := strings.Repeat("ä", listTasksGoalRunes+50)
	var ids []string
	for i := 0; i < 3; i++ {
		task, err := f.m.CreateTaskWithOptions("bounded-list-probe", long, db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		ids = append(ids, task.ID)
	}
	call := func(args string) (rows []map[string]any, total int, more bool) {
		t.Helper()
		res, err := f.s.toolListTasks().Call(f.ctx, json.RawMessage(args), nil)
		if err != nil || res.IsError {
			t.Fatalf("list_tasks %s: err=%v res=%s", args, err, res.Flatten())
		}
		var out struct {
			Tasks []map[string]any `json:"tasks"`
			Total int              `json:"total"`
			More  bool             `json:"more"`
		}
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out.Tasks, out.Total, out.More
	}
	rows, total, more := call(`{"q":"bounded-list-probe","limit":2}`)
	if len(rows) != 2 || total != 3 || !more {
		t.Fatalf("page 1: rows=%d total=%d more=%v", len(rows), total, more)
	}
	// Newest first.
	if rows[0]["id"] != ids[2] || rows[1]["id"] != ids[1] {
		t.Fatalf("order=%v,%v want %v,%v", rows[0]["id"], rows[1]["id"], ids[2], ids[1])
	}
	goal := rows[0]["goal"].(string)
	if got := len([]rune(goal)); got != listTasksGoalRunes+1 || rows[0]["goal_truncated"] != true {
		t.Fatalf("goal has %d runes (truncated=%v), want %d plus the ellipsis", got, rows[0]["goal_truncated"], listTasksGoalRunes)
	}
	rows, total, more = call(`{"q":"bounded-list-probe","limit":2,"offset":2}`)
	if len(rows) != 1 || total != 3 || more || rows[0]["id"] != ids[0] {
		t.Fatalf("page 2: rows=%v total=%d more=%v", rows, total, more)
	}
	if rows, total, _ = call(`{"q":"no task carries this text 7f3a"}`); len(rows) != 0 || total != 0 {
		t.Fatalf("no match: rows=%v total=%d", rows, total)
	}
}

// answer_task_operator resumes exactly the intent that asked, records the answer
// as relayed (not as typed by the operator), and refuses everything else.
func TestAnswerTaskOperator(t *testing.T) {
	f := newRelayFixture(t)
	prov := &usageAttemptProvider{}
	f.s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return agent.NewPlanner(prov, "test-model", f.m.dir, nil, 0, 0), agent.NewWorker(prov, "test-model", f.m.dir, nil, 0, 0)
	})
	task := f.newTask(t, f.conv.ID)
	asked := pausedIntent(t, task, "read the upload", "which account should I use?")
	byHand := pausedIntent(t, task, "paused by hand", "")
	call := func(args map[string]any) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(args)
		res, err := f.s.toolAnswerTaskOperator().Call(f.ctx, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	for name, args := range map[string]map[string]any{
		"unknown task":       {"task_id": "999999999", "intent_id": asked, "answer": "x"},
		"empty answer":       {"task_id": task.ID, "intent_id": asked, "answer": "  "},
		"no intent":          {"task_id": task.ID, "answer": "x"},
		"intent not waiting": {"task_id": task.ID, "intent_id": byHand, "answer": "x"},
		"unknown intent":     {"task_id": task.ID, "intent_id": 999999999, "answer": "x"},
		"answer too long":    {"task_id": task.ID, "intent_id": asked, "answer": strings.Repeat("a", 4001)},
	} {
		if out, isErr := call(args); !isErr {
			t.Fatalf("%s: accepted (%s)", name, out)
		}
	}
	if st, _ := task.Store.GetNode(asked); st == nil || st.State != "paused" {
		t.Fatalf("a refused call changed the waiting intent: %+v", st)
	}

	out, isErr := call(map[string]any{"task_id": task.ID, "intent_id": asked, "answer": "use the QA account"})
	if isErr || !strings.Contains(out, "answer delivered") {
		t.Fatalf("answer refused: %s", out)
	}
	// The answer is on the intent, authored by the relay, and is no operator
	// provenance: only a turn the operator typed is.
	acts, _, err := task.Store.ActivityList(&asked, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var answerID int64
	for _, a := range acts {
		if a.Kind == "user" && a.Summary == "use the QA account" {
			if a.Worker != operatorRelayAuthor {
				t.Fatalf("relayed answer authored by %q, want %q", a.Worker, operatorRelayAuthor)
			}
			answerID = a.ID
		}
	}
	if answerID == 0 {
		t.Fatalf("the answer is not in the intent transcript: %+v", acts)
	}
	if ok, err := task.Store.ActivityMatchesProvenance(answerID, true); err != nil || ok {
		t.Fatalf("a relayed answer counts as operator provenance (ok=%v err=%v)", ok, err)
	}
	if pending, err := task.Store.PendingOperatorQuestions(); err != nil || len(pending) != 0 {
		t.Fatalf("the question is still pending after the answer: %v (%v)", pending, err)
	}
	// The intent left 'paused' (it runs, or has already finished on the test model).
	deadline := time.Now().Add(20 * time.Second)
	for {
		n, err := task.Store.GetNode(asked)
		if err != nil || n == nil {
			t.Fatalf("intent: %v", err)
		}
		if n.State != "paused" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the answered intent is still paused")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A second answer has nothing to answer.
	if out, isErr := call(map[string]any{"task_id": task.ID, "intent_id": asked, "answer": "again"}); !isErr {
		t.Fatalf("a second answer was accepted: %s", out)
	}
	// The hand-paused intent was never touched.
	if n, _ := task.Store.GetNode(byHand); n == nil || n.State != "paused" {
		t.Fatalf("hand-paused intent changed: %+v", n)
	}
}
