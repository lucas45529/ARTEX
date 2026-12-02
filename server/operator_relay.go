package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// This file makes a worker's operator question reach the chat the task was
// started from, and lets that chat answer it:
//   - relayOperatorQuestion writes the question into the origin conversation;
//   - pendingOperatorNote puts the open questions in front of the orchestration
//     agent on the operator's next message;
//   - answer_task_operator resumes the waiting intent with the answer;
//   - taskState tells the status tools what a task is doing in plain words.

// operatorRelayAuthor is the activity author of an answer an orchestration agent
// relays. It is deliberately not "user": only a turn typed by the operator counts
// as operator provenance (db.ActivityMatchesProvenance).
const operatorRelayAuthor = "orchestrator"

// relayOperatorQuestion shows the question of a pausing intent in the chat
// conversation the task was created from. Best effort: a task without an origin
// conversation, or a failed write, changes nothing for the intent.
func (e *Engine) relayOperatorQuestion(t *Task, intentID int64, question string) {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	convID, err := e.m.pg.TaskOriginConversation(taskID)
	if err != nil || convID <= 0 {
		return
	}
	conv, err := e.m.pg.GetConversation(convID)
	if err != nil || conv == nil {
		return
	}
	text := fmt.Sprintf("Task #%s is waiting for your answer (intent #%d). The worker asks:\n\n%s\n\nReply here and I pass your answer on, or answer in the task's intent chat.",
		t.ID, intentID, strings.TrimSpace(question))
	if _, err := e.m.pg.AppendConvActivity(convID, db.Activity{Worker: conv.AgentKey, Kind: "text",
		Summary: firstLine(text, 200), Detail: text}); err != nil {
		log.Printf("[ask_operator] task %s intent #%d: relay to conversation %d failed: %v", t.ID, intentID, convID, err)
		return
	}
	_ = e.m.pg.TouchConversation(convID)
}

// pendingOperatorQuestion is one open operator question of a task.
type pendingOperatorQuestion struct {
	TaskID   string `json:"task_id"`
	IntentID int64  `json:"intent_id"`
	Question string `json:"question"`
}

// pendingOperatorQuestionsOf lists the open operator questions of the live tasks
// created from a conversation.
func (s *Server) pendingOperatorQuestionsOf(convID int64) []pendingOperatorQuestion {
	ids, err := s.m.pg.ConversationTaskIDs(convID)
	if err != nil {
		return nil
	}
	var out []pendingOperatorQuestion
	for _, id := range ids {
		t, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok || t.Store == nil {
			continue
		}
		qs, err := t.Store.PendingOperatorQuestions()
		if err != nil {
			continue
		}
		for iid, q := range qs {
			out = append(out, pendingOperatorQuestion{TaskID: t.ID, IntentID: iid, Question: q})
		}
	}
	return out
}

// pendingOperatorNote is appended to an operator message for the orchestration
// agent of a conversation whose tasks wait for an operator reply. The questions
// are worker-written text and go inside a data frame. "" when nothing waits.
func (s *Server) pendingOperatorNote(convID int64) string {
	qs := s.pendingOperatorQuestionsOf(convID)
	if len(qs) == 0 {
		return ""
	}
	blob, err := json.Marshal(qs)
	if err != nil {
		return ""
	}
	return "\n\n[Platform note, not typed by the operator] Tasks started from this conversation have work that is paused until the operator answers a question. " +
		"If the operator's message above answers one of them, pass that answer on with answer_task_operator(task_id, intent_id, answer), in the operator's words. " +
		"If it does not, tell the operator which question is open. Never invent an answer.\n" +
		agent.FrameTriggerData(string(blob))
}

// taskState describes what a task is doing right now for the status tools:
// the resolved status, the intent counts, how many intents wait for an operator
// reply, and one sentence (state_hint) naming the next step that moves the task.
func (s *Server) taskState(t *Task) map[string]any {
	status := s.resolvedTaskStatus(t)
	out := map[string]any{"task_id": t.ID, "status": status}
	counts := map[string]int{}
	waiting := 0
	if t.Store != nil {
		if c, err := t.Store.IntentStateCounts(); err == nil {
			counts = c
		}
		if counts["paused"] > 0 {
			if qs, err := t.Store.PendingOperatorQuestions(); err == nil {
				waiting = len(qs)
			}
		}
	}
	if len(counts) > 0 {
		out["intents"] = counts
	}
	if waiting > 0 {
		out["waiting_for_operator"] = waiting
	}
	if llm := t.llmStateSnapshot(); llm.FailoverState == "chain_exhausted" && s.chainFallbackAvailable() && !isTerminalStatus(status) {
		out["llm_note"] = "The LLM profiles assigned to this task are exhausted (" + firstLine(llm.FailoverReason, 200) + "); it continues on the LLM failover pool."
	}
	llm := t.llmStateSnapshot()
	active := counts["open"] + counts["running"]
	switch {
	case status == "failed":
		reason := ""
		if t.Store != nil {
			reason, _ = t.Store.LastTaskError()
		}
		if reason != "" {
			out["last_error"] = firstLine(reason, 400)
		}
		out["state_hint"] = "The task failed and is not running; no worker will start. Fix the cause named in last_error, then spawn a new task (or add a goal with set_goals to revive this one)."
	case isTerminalStatus(status):
		out["state_hint"] = "The task has ended (" + status + ")."
	case status == "queued":
		out["state_hint"] = "The task waits in the queue for a free task slot; it starts by itself."
	case status == "paused":
		out["state_hint"] = "The whole task is paused; nothing runs until resume_task(task_id)."
	case llm.FailoverState == "chain_exhausted" && !s.chainFallbackAvailable():
		out["llm_error"] = firstLine(llm.FailoverReason, 400)
		out["state_hint"] = "Every LLM profile assigned to this task is exhausted (see llm_error), so no planner or worker step can run until its profile chain is edited or reset (task page, or a new task without llm_profile_ids)."
	case waiting > 0 && active == 0:
		out["status_detail"] = "waiting_for_operator"
		out["state_hint"] = fmt.Sprintf("Work ran and then stopped on %d open operator question(s) (paused_intents carries each question). Nothing continues until a question is answered: answer_task_operator(task_id, intent_id, answer).", waiting)
	case waiting > 0:
		out["state_hint"] = fmt.Sprintf("%d intent(s) wait for an operator reply (see paused_intents) while other work continues.", waiting)
	case status == "created":
		out["state_hint"] = "The task is created and starting (goal decomposition, or waiting for an LLM); no worker has been admitted yet."
	}
	return out
}

func (s *Server) toolAnswerTaskOperator() actool.CoreTool {
	return wrTool("answer_task_operator",
		"Pass the operator's answer on to a worker that asked a question with ask_operator and paused. The intent resumes at once with the answer as its next input. "+
			"Use it only for an intent that get_task_graph lists under paused_intents with waiting_for=operator_reply, and only with an answer the operator actually gave in this conversation (or a fact you can read from the platform, such as the path of a file handed to the task). A file of this chat whose full path the answer names is copied into the task and its path in the answer replaced. Never invent an answer.",
		objSchema(map[string]any{
			"task_id":   strParam("task id"),
			"intent_id": map[string]any{"type": "integer", "description": "the paused intent that asked (paused_intents[].id)"},
			"answer":    strParam("the answer for the worker, at most 4000 characters"),
		}, "task_id", "intent_id", "answer"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID   string `json:"task_id"`
				IntentID int64  `json:"intent_id"`
				Answer   string `json:"answer"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(strings.TrimSpace(a.TaskID))
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			answer := strings.TrimSpace(a.Answer)
			if answer == "" {
				return actool.Errorf("answer is required"), nil
			}
			if len([]rune(answer)) > 4000 {
				return actool.Errorf("answer must not exceed 4000 characters"), nil
			}
			if a.IntentID <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			if reason := s.workerMessageRefusal(t); reason != "" {
				return actool.Errorf(reason), nil
			}
			questions, err := t.Store.PendingOperatorQuestions()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if _, waiting := questions[a.IntentID]; !waiting {
				return actool.Errorf(fmt.Sprintf("intent #%d of task %s is not waiting for an operator reply (see paused_intents in get_task_graph)", a.IntentID, t.ID)), nil
			}
			// A chat file the answer names goes to the task with it.
			handOff := s.newHandOffPlan(ctx)
			handOff.scan(answer)
			s.deliverHandOff(handOff, t)
			answer = handOff.rewrite(answer)
			requestID := fmt.Sprintf("orch-%s-%d-%d", t.ID, a.IntentID, time.Now().UnixNano())
			agentMessage := "[Answer passed on by the orchestration agent of the operator's chat. It was not typed by the operator into this intent.]\n" + answer
			if err := s.engine.runDetachedIntentAs(s.ctx, t, a.IntentID, requestID, operatorRelayAuthor, answer, agentMessage); err != nil {
				return actool.Errorf("the answer was not delivered: " + err.Error()), nil
			}
			return withHandOffNote(actool.Text(fmt.Sprintf("answer delivered: intent #%d of task %s is running again", a.IntentID, t.ID)), handOff.note(t.ID)), nil
		})
}

func (s *Server) toolResumeTask() actool.CoreTool {
	return wrTool("resume_task", "Resume a paused task (the counterpart of pause_task): its planner and workers continue where they stopped. A task that is not paused is refused; a task whose work waits for an operator reply is not paused as a whole, answer that question with answer_task_operator instead.",
		objSchema(map[string]any{"task_id": strParam("the id of the task to resume")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(strings.TrimSpace(a.TaskID))
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			res, err := s.applyTaskControl(t, "resume")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("task %s resumed: %s", t.ID, res.Status)), nil
		})
}
